package gate

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vp"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

const (

	// signingKey is the Vault Transit key the gate signs its presentation
	// requests with, certified by the certificate chain stored with it.
	signingKey = "oid4vc-gate"

	// requestPath is where wallets fetch a fresh boarding presentation
	// request.
	requestPath = "/gate"
)

// Service =============================================================================================================

// Service is the boarding gate service: a verifier wallets present their
// boarding pass and passport to, which decides whether the passenger
// boards — when the boarding pass is the passport holder's, for this
// gate. BaseURL is its public URL.
type Service struct {
	BaseURL    string
	cfg        co.GateConfig
	verifier   *oid4vp.Verifier
	listener   net.Listener
	httpServer *http.Server
}

// NewService constructs the gate Service cfg configures: it loads the DCQL
// query, signs its presentation requests with its Vault Transit key,
// certified by the chain stored with it, trusts the issuer at
// cfg.IssuerUrl — its identifier from its metadata, its keys from its
// JWKS — and binds its listener.
func NewService(cfg co.GateConfig) (*Service, error) {
	if cfg.Addr == "" || cfg.IssuerUrl == "" || cfg.DcqlQuery == "" || cfg.Name == "" {
		return nil, fmt.Errorf("gate: addr, issuer url, dcql query, and name are required")
	}

	// Load the gate's DCQL query
	data, err := os.ReadFile(filepath.Join(co.ConfigDir(), cfg.DcqlQuery))
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}
	query, err := protocol.ParseDcqlQuery(data)
	if err != nil {
		return nil, fmt.Errorf("gate: %s: %w", cfg.DcqlQuery, err)
	}

	// Sign requests with the gate's Transit key, certified by its chain
	signer, err := vault.NewTransitSigner(signingKey)
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}
	chain, err := vault.NewTransitAccessor().CertificateChain(signingKey)
	if err != nil {
		return nil, fmt.Errorf("gate: %w", err)
	}

	// Trust the issuer of the boarding passes and passports
	metadata, err := co.NewHttpGetRequest(cfg.IssuerUrl + "/.well-known/openid-credential-issuer").Fetch[protocol.CredentialIssuerMetadata](http.DefaultClient)
	if err != nil {
		return nil, fmt.Errorf("gate: discover issuer: %w", err)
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

// RequestUrl returns where wallets fetch a fresh boarding presentation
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
	if err := oid4vp.RegisterHandlers(mux, requestPath, s.verifier, s.board); err != nil {
		return err
	}
	s.httpServer = &http.Server{Handler: mux}
	go func() { _ = s.httpServer.Serve(s.listener) }()
	return nil
}

// Private -------------------------------------------------------------------------------------------------------------

// board decides whether the passenger whose boarding pass and passport
// credentials verified boards: the boarding pass must be the passport
// holder's, and for s's gate. Answers with the decision to board; a denial
// is an access_denied error giving the reason.
func (s *Service) board(credentials map[string]*oid4vp.VerifiedCredential) (*protocol.DirectPostResponse, error) {
	boardingPass, passport := oid4vp.Presented(credentials, "boarding_pass"), oid4vp.Presented(credentials, "passport")
	if boardingPass == nil || passport == nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "boarding requires a boarding pass and a passport")
	}

	// The boarding pass must be the passport holder's
	boardingPassClaims, passportClaims := boardingPass.SubjectClaims(), passport.SubjectClaims()
	passengerName := fmt.Sprintf("%v %v", passportClaims["firstName"], passportClaims["familyName"])
	if boardingPass.Subject != passport.Subject || boardingPassClaims["passengerName"] != passengerName {
		return nil, s.deny(passengerName, "the boarding pass isn't for the passport holder")
	}

	// And for this gate
	if gate := fmt.Sprint(boardingPassClaims["gate"]); gate != s.cfg.Name {
		return nil, s.deny(passengerName, fmt.Sprintf("the boarding pass is for gate %s, not gate %s", gate, s.cfg.Name))
	}

	co.InfoF("Boarding %q at gate %s: flight %v, seat %v",
		passengerName, s.cfg.Name, boardingPassClaims["flightNumber"], boardingPassClaims["seat"])
	return protocol.NewDirectPostResponse("").WithBoard(true), nil
}

// deny logs that passengerName is denied boarding at s's gate for reason,
// and returns the access_denied error giving it.
func (s *Service) deny(passengerName, reason string) error {
	co.InfoF("Denied boarding %q at gate %s: %s", passengerName, s.cfg.Name, reason)
	return protocol.NewErrorResponse(protocol.ErrorAccessDenied, "%s", reason)
}
