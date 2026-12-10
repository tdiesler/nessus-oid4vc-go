package checkin

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vp"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

const (

	// deskRole is the Vault database role check-in desk credentials come
	// from.
	deskRole = "checkin-desk"

	// signingKey is the Vault Transit key the desk signs its presentation
	// requests with, certified by the certificate chain stored with it.
	signingKey = "oid4vc-checkin"

	// requestPath is where wallets fetch a fresh check-in presentation
	// request.
	requestPath = "/checkin"
)

// Service =============================================================================================================

// Service is the check-in service: a verifier wallets present their airline
// ticket and passport to, which — when the ticket is the passport holder's
// — records a boarding pass in the check-in database and offers it,
// pre-authorized, through the vault issuer. It acts in Vault as itself,
// through Kubernetes auth, or as its configured userpass user. BaseURL is
// its public URL.
type Service struct {
	BaseURL    string
	cfg        co.CheckinConfig
	verifier   *oid4vp.Verifier
	listener   net.Listener
	httpServer *http.Server

	mu         sync.Mutex
	vaultToken *vault.AccessToken
}

// NewService constructs the check-in Service cfg configures: it loads the
// DCQL query, signs its presentation requests with its Vault Transit key,
// certified by the chain stored with it, trusts the issuer at
// cfg.IssuerUrl — its identifier from its metadata, its keys from its
// JWKS — and binds its listener.
func NewService(cfg co.CheckinConfig) (*Service, error) {
	if cfg.Addr == "" || cfg.IssuerUrl == "" || cfg.DbUrl == "" || cfg.DcqlQuery == "" || cfg.Gate == "" {
		return nil, fmt.Errorf("checkin: addr, issuer url, db url, dcql query, and gate are required")
	}
	if cfg.VaultKubernetesRole == "" && cfg.VaultUser == "" {
		return nil, fmt.Errorf("checkin: a vault kubernetes role or vault user is required")
	}

	// Load the desk's DCQL query
	data, err := os.ReadFile(filepath.Join(co.ConfigDir(), cfg.DcqlQuery))
	if err != nil {
		return nil, fmt.Errorf("checkin: %w", err)
	}
	query, err := protocol.ParseDcqlQuery(data)
	if err != nil {
		return nil, fmt.Errorf("checkin: %s: %w", cfg.DcqlQuery, err)
	}

	// Sign requests with the desk's Transit key, certified by its chain
	signer, err := vault.NewTransitSigner(signingKey)
	if err != nil {
		return nil, fmt.Errorf("checkin: %w", err)
	}
	chain, err := vault.NewTransitAccessor().CertificateChain(signingKey)
	if err != nil {
		return nil, fmt.Errorf("checkin: %w", err)
	}

	// Trust the issuer it issues through
	metadata, err := co.NewHttpGetRequest(cfg.IssuerUrl + "/.well-known/openid-credential-issuer").Fetch[protocol.CredentialIssuerMetadata](http.DefaultClient)
	if err != nil {
		return nil, fmt.Errorf("checkin: discover issuer: %w", err)
	}
	verifier, err := oid4vp.NewVerifier(cfg.Addr+requestPath+"/response", query, signer, chain)
	if err != nil {
		return nil, err
	}
	verifier.WithTrustedIssuer(metadata.CredentialIssuer, cfg.IssuerUrl+"/jwks.json")

	// Bind the address Start will serve on
	bind := cfg.Bind
	if bind == "" {
		addr, err := url.Parse(cfg.Addr)
		if err != nil {
			return nil, err
		}
		bind = addr.Host
	}
	listener, err := net.Listen("tcp", bind)
	if err != nil {
		return nil, err
	}

	return &Service{BaseURL: cfg.Addr, cfg: cfg, verifier: verifier, listener: listener}, nil
}

// RequestUrl returns where wallets fetch a fresh check-in presentation
// request.
func (s *Service) RequestUrl() string {
	return s.BaseURL + requestPath
}

// Shutdown gracefully stops a running service started by Start. Calling it
// without a prior Start, or more than once, is a no-op.
func (s *Service) Shutdown() error {
	if s.httpServer == nil {
		return nil
	}
	httpServer := s.httpServer
	s.httpServer = nil
	return httpServer.Shutdown(context.Background())
}

// Start begins serving on s's bound listener in the background, returning
// immediately.
func (s *Service) Start() error {
	mux := http.NewServeMux()
	if err := oid4vp.RegisterHandlers(mux, requestPath, s.verifier, s.checkIn); err != nil {
		return err
	}
	s.httpServer = &http.Server{Handler: mux}
	go func() { _ = s.httpServer.Serve(s.listener) }()
	return nil
}

// Private -------------------------------------------------------------------------------------------------------------

// checkIn checks in the passenger whose ticket and passport credentials
// verified: the ticket must name the passport holder; a boarding pass for
// the ticket's flight, with a seat, boarding group, and s's gate, is
// recorded and offered pre-authorized to the passport's subject, in the
// ticket's format. Answers with the offer's link as redirect_uri.
func (s *Service) checkIn(credentials map[string]*oid4vp.VerifiedCredential) (*protocol.DirectPostResponse, error) {
	ticket, passport := oid4vp.Presented(credentials, "ticket"), oid4vp.Presented(credentials, "passport")
	if ticket == nil || passport == nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "check-in requires an airline ticket and a passport")
	}

	// The ticket must be the passport holder's
	ticketClaims, passportClaims := ticket.SubjectClaims(), passport.SubjectClaims()
	passengerName := fmt.Sprintf("%v %v", passportClaims["firstName"], passportClaims["familyName"])
	if ticket.Subject != passport.Subject || ticketClaims["passengerName"] != passengerName {
		return nil, protocol.NewErrorResponse(protocol.ErrorAccessDenied, "the ticket isn't for the passport holder")
	}

	// Record the boarding pass, as the check-in desk
	vaultToken, err := s.login()
	if err != nil {
		return nil, err
	}
	boardingPass, err := newAssignedBoardingPass(passport.Subject, passengerName, s.cfg.Gate, ticketClaims)
	if err != nil {
		return nil, err
	}
	if err := s.record(vaultToken, boardingPass); err != nil {
		return nil, err
	}
	co.InfoF("Checked in %q for flight %s: seat %s, group %s, gate %s",
		boardingPass.Passenger, boardingPass.FlightNumber, boardingPass.Seat, boardingPass.BoardingGroup, boardingPass.Gate)

	// Offer it, pre-authorized, through the issuer
	credentialConfigurationId := "boarding_pass_jwt"
	if ticket.Format == protocol.FormatDcSdJwt {
		credentialConfigurationId = "boarding_pass_sd"
	}
	offerRequest := co.NewHttpGetRequest(s.cfg.IssuerUrl + "/protocol/oid4vc/create-credential-offer")
	offerRequest.Params = protocol.NewCreateCredentialOfferRequest(credentialConfigurationId, passport.Subject).WithPreAuthorized(true).ToValues()
	offerRequest.WithVaultToken(vaultToken.Token)
	offer, err := offerRequest.Fetch[protocol.CredentialOfferURI](http.DefaultClient)
	if err != nil {
		return nil, fmt.Errorf("checkin: offer boarding pass: %w", err)
	}
	return protocol.NewDirectPostResponse(offer.OfferLink()), nil
}

// login returns s's Vault token, logging in — through its Kubernetes auth
// role, or as its userpass user — when it has none or it's about to
// expire.
func (s *Service) login() (*vault.AccessToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vaultToken != nil && time.Until(s.vaultToken.ExpiresAt) >= time.Minute {
		return s.vaultToken, nil
	}

	var token *vault.AccessToken
	var err error
	if s.cfg.VaultKubernetesRole != "" {
		token, err = vault.KubernetesLogin(s.cfg.VaultKubernetesRole)
	} else {
		token, err = vault.UserpassLogin(s.cfg.VaultUser, s.cfg.VaultPassword)
	}
	if err != nil {
		return nil, fmt.Errorf("checkin: vault login: %w", err)
	}
	s.vaultToken = token
	return token, nil
}

// record upserts boardingPass into the check-in database, with desk
// credentials obtained with vaultToken and revoked again.
func (s *Service) record(vaultToken *vault.AccessToken, boardingPass BoardingPass) error {
	databases := vault.NewDatabaseAccessor()
	credentials, err := databases.Credentials(vaultToken, deskRole)
	if err != nil {
		return err
	}
	defer func() {
		if err := databases.RevokeLease(vaultToken, credentials.LeaseId); err != nil {
			co.WarnF("Cannot revoke desk credentials: %v", err)
		}
	}()

	connConfig, err := pgx.ParseConfig(s.cfg.DbUrl)
	if err != nil {
		return fmt.Errorf("checkin: parse db url: %w", err)
	}
	connConfig.User = credentials.Username
	connConfig.Password = credentials.Password
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, connConfig)
	if err != nil {
		return fmt.Errorf("checkin: connect: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	_, err = conn.Exec(ctx, `INSERT INTO boarding_passes
		(passenger, boarding_ref, passenger_name, flight_number, seat, boarding_group, gate, departure_date_time)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (passenger) DO UPDATE SET boarding_ref = $2, passenger_name = $3, flight_number = $4,
			seat = $5, boarding_group = $6, gate = $7, departure_date_time = $8`,
		boardingPass.Passenger, boardingPass.BoardingRef, boardingPass.PassengerName, boardingPass.FlightNumber,
		boardingPass.Seat, boardingPass.BoardingGroup, boardingPass.Gate, boardingPass.DepartureDateTime)
	if err != nil {
		return fmt.Errorf("checkin: record boarding pass: %w", err)
	}
	return nil
}

// BoardingPass ========================================================================================================

// BoardingPass is a check-in database record: the Passenger (their
// username) it's for, and its claims.
type BoardingPass struct {
	Passenger         string
	BoardingRef       string
	PassengerName     string
	FlightNumber      string
	Seat              string
	BoardingGroup     string
	Gate              string
	DepartureDateTime string
}

// NewBoardingPass constructs a BoardingPass.
func NewBoardingPass(passenger, boardingRef, passengerName, flightNumber, seat, boardingGroup, gate, departureDateTime string) BoardingPass {
	return BoardingPass{
		Passenger:         passenger,
		BoardingRef:       boardingRef,
		PassengerName:     passengerName,
		FlightNumber:      flightNumber,
		Seat:              seat,
		BoardingGroup:     boardingGroup,
		Gate:              gate,
		DepartureDateTime: departureDateTime,
	}
}

// Functions -----------------------------------------------------------------------------------------------------------

// newAssignedBoardingPass assigns passenger a boarding pass for the flight
// ticketClaims name, boarding at gate: a random reference and seat, the
// boarding group following the seat's row.
func newAssignedBoardingPass(passenger, passengerName, gate string, ticketClaims map[string]any) (BoardingPass, error) {
	row, err := rand.Int(rand.Reader, big.NewInt(30))
	if err != nil {
		return BoardingPass{}, err
	}
	letter, err := rand.Int(rand.Reader, big.NewInt(6))
	if err != nil {
		return BoardingPass{}, err
	}
	ref := make([]byte, 3)
	if _, err := rand.Read(ref); err != nil {
		return BoardingPass{}, err
	}

	seatRow := row.Int64() + 1
	return NewBoardingPass(passenger, fmt.Sprintf("BRD-%X", ref), passengerName,
		fmt.Sprint(ticketClaims["flightNumber"]),
		fmt.Sprintf("%d%c", seatRow, 'A'+letter.Int64()),
		fmt.Sprint((seatRow-1)/10+1),
		gate,
		fmt.Sprint(ticketClaims["departureDateTime"])), nil
}
