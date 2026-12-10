package oid4vci

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/jwtvc"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/sdjwt"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

// Default lifetimes for issued authorization codes, access tokens, refresh
// tokens, Credential Endpoint nonces, and credential offers.
const (
	codeTTL         = 1 * time.Minute
	tokenTTL        = 5 * time.Minute
	refreshTokenTTL = 30 * time.Minute
	nonceTTL        = 1 * time.Minute
	offerTTL        = 1 * time.Hour
)

// errLoginFailed marks CompleteLogin's rejection of the submitted
// username/password, which the login form reports in place rather than
// ending the authorization request.
var errLoginFailed = errors.New("login failed")

// CredentialIssuer =======================================================================================================

// CredentialIssuer is this service's own OID4VCI Credential Issuer,
// fronting Vault: it owns client registration and the Authorization Code
// flow's code/token lifecycle (its OAuth 2.0 Authorization Server role),
// authorizes and serves claims for /userinfo and the Credential Endpoint,
// delegates authentication (Vault's userpass auth method) and claims
// (Vault's KV v2 engine) to Vault underneath, and signs id_tokens itself
// via signer. See issue #17 for why — Vault's own OIDC provider issues a
// capability-less token usable only at its own /userinfo.
type CredentialIssuer struct {
	Issuer     string
	BaseURL    string
	cfg        *co.AppConfig
	clients    map[string]*Client
	sessions   *SessionStore
	nonces     *NonceStore
	offers     *OfferStore
	signer     *vault.TransitSigner
	listener   net.Listener
	httpServer *http.Server
}

// NewCredentialIssuer constructs a CredentialIssuer for baseUrl (this
// service's externally-visible identity — used as the "iss" claim and to
// build its endpoint URLs), listening on bindAddr — baseUrl's host when
// empty.
func NewCredentialIssuer(baseUrl, bindAddr string) (*CredentialIssuer, error) {

	cfg, err := co.GetAppConfig()
	if err != nil {
		return nil, err
	}

	// This server's one registered client. cfg.OidcClient is just this
	// service's own config value — unlike pkg/oauth (which drives Vault's
	// own OIDC provider and so needs Vault's generated client_id), this
	// server's client registry is entirely its own, so there's nothing to
	// resolve from Vault. It's a public client: the caller is a holder
	// holder, which can't be expected to hold a secret.
	clients := map[string]*Client{
		cfg.OidcClient: NewClient(cfg.OidcClient, cfg.RedirectUri),
	}

	// Sign id_tokens via Vault transit.
	signer, err := vault.NewTransitSigner("oid4vc-issuer")
	if err != nil {
		return nil, err
	}

	// Bind the address Start will serve on.
	if bindAddr == "" {
		aux, err := url.Parse(baseUrl)
		if err != nil {
			return nil, err
		}
		bindAddr = aux.Host
	}
	listener, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, err
	}

	return &CredentialIssuer{
		Issuer:   baseUrl,
		BaseURL:  baseUrl,
		cfg:      cfg,
		clients:  clients,
		sessions: NewSessionStore(),
		nonces:   NewNonceStore(),
		offers:   NewOfferStore(),
		listener: listener,
		signer:   signer,
	}, nil
}

// NewCredentialIssuerFromConfig constructs a CredentialIssuer using
// this project's own AppConfig: cfg.Oid4vciAddr as its issuer identity,
// listening on cfg.Oid4vciBind.
func NewCredentialIssuerFromConfig() (*CredentialIssuer, error) {
	cfg, err := co.GetAppConfig()
	if err != nil {
		return nil, err
	}
	return NewCredentialIssuer(cfg.Oid4vciAddr, cfg.Oid4vciBind)
}

func (ci *CredentialIssuer) WithIssuer(issuer string) *CredentialIssuer {
	ci.Issuer = issuer
	return ci
}

// Start begins serving on this server's bound listener in the background,
// returning immediately — the thing a Kubernetes container's entrypoint
// would call before blocking on its own signal handling.
func (ci *CredentialIssuer) Start() error {
	ci.httpServer = &http.Server{Handler: NewMux(ci)}
	go func() { _ = ci.httpServer.Serve(ci.listener) }()
	return nil
}

// Shutdown gracefully stops a running server started by Start. Calling it
// without a prior Start, or more than once, is a no-op.
func (ci *CredentialIssuer) Shutdown() error {
	if ci.httpServer == nil {
		return nil
	}
	httpServer := ci.httpServer
	ci.httpServer = nil
	return httpServer.Shutdown(context.Background())
}

// AuthorizedCredentialConfigurationId resolves accessToken back to its
// Session and looks up which credential_configuration_id
// credentialIdentifier belongs to, among the authorization_details that
// access token was actually granted at token exchange — the Credential
// Endpoint's authorization barrier: a holder may only request a
// credential_identifier its own access token was granted.
func (ci *CredentialIssuer) AuthorizedCredentialConfigurationId(accessToken, credentialIdentifier string) (string, error) {
	session, err := ci.sessions.Session(accessToken)
	if err != nil {
		return "", err
	}

	for _, detail := range session.AuthorizationDetails {
		for _, id := range detail.CredentialIdentifiers {
			if id == credentialIdentifier {
				return detail.CredentialConfigurationId, nil
			}
		}
	}
	return "", protocol.NewErrorResponse(protocol.ErrorUnknownCredentialIdentifier, "access token is not authorized for credential identifier %q", credentialIdentifier)
}

// CompleteLogin authenticates username/password against Vault's userpass
// auth method on the holder's behalf, and mints a single-use authorization
// code bound to the resulting Vault token and scope. With issuerState
// (OID4VCI §5.1.3), the code is bound to the credential offer carrying it
// too, and only that offer's target user may log in.
func (ci *CredentialIssuer) CompleteLogin(clientId, redirectUri, scope, issuerState, username, password string) (string, error) {
	if _, err := ci.assertClient(clientId, redirectUri); err != nil {
		return "", err
	}

	// Resolve the credential offer, if any
	var offer *OfferState
	if issuerState != "" {
		var err error
		if offer, err = ci.offers.ByIssuerState(issuerState); err != nil {
			return "", protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "issuer_state: %v", err)
		}
	}

	vaultToken, err := vault.UserpassLogin(username, password)
	if err != nil {
		return "", fmt.Errorf("%w: %q: %v", errLoginFailed, username, err)
	}

	session := NewSession(username, vaultToken, clientId, redirectUri, scope, codeTTL)
	if offer != nil {
		if username != offer.TargetUser {
			return "", protocol.NewErrorResponse(protocol.ErrorAccessDenied, "credential offer is not for %q", username)
		}
		session.WithOfferId(offer.OfferId)
	}
	return ci.sessions.IssueCode(session)
}

// CreateCredentialOffer creates a credential offer of
// credentialConfigurationId for targetUser, on behalf of accessToken's
// holder, and returns its reference: the offer is fetchable at the
// returned CredentialOfferURI's OfferURI (see ResolveCredentialOffer) until
// it's redeemed or expires. Vault decides whether the caller may create it:
// the caller's own Vault token must hold "create" on
// vault.OfferPermissionPath(targetUser, credentialConfigurationId). Without
// preAuth, the offer carries an authorization_code grant. With preAuth, it
// carries a pre-authorized_code grant instead: the code wraps a snapshot
// of targetUser's claims, read through the configuration's claims mapper
// with the caller's own Vault token — so the caller must be able to read
// what they offer; with txCode, redeeming it also requires a generated
// transaction code, returned in the CredentialOfferURI's TxCode for
// delivery out of band.
func (ci *CredentialIssuer) CreateCredentialOffer(accessToken, credentialConfigurationId, targetUser string, preAuth, txCode bool) (*protocol.CredentialOfferURI, error) {
	session, err := ci.sessions.Session(accessToken)
	if err != nil {
		return nil, err
	}
	vaultToken, err := session.requireVaultToken()
	if err != nil {
		return nil, err
	}
	return ci.createCredentialOffer(session.Subject, vaultToken, credentialConfigurationId, targetUser, preAuth, txCode)
}

// CreateCredentialOfferWithVaultToken is CreateCredentialOffer for a
// caller authenticating natively with their own Vault token instead of an
// access token — a backend service that knows this issuer is backed by
// Vault. The offer's creator is the token's own Identity entity.
func (ci *CredentialIssuer) CreateCredentialOfferWithVaultToken(token, credentialConfigurationId, targetUser string, preAuth, txCode bool) (*protocol.CredentialOfferURI, error) {
	vaultToken := vault.NewAccessToken(token)
	creator, err := vault.NewAuthorizationAccessor().EntityName(vaultToken)
	if err != nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidToken, "%v", err)
	}
	return ci.createCredentialOffer(creator, vaultToken, credentialConfigurationId, targetUser, preAuth, txCode)
}

// ExchangeCode redeems code for an access token and a signed id_token,
// binding the exchange to the same client and redirect_uri the code was
// issued for (RFC 6749 §4.1.3). Clients registered here are public (RFC
// 6749 §2.3), so this doesn't authenticate the caller beyond clientId. The
// response's authorization_details (OID4VCI §6.2) are derived from the
// scope the authorization code was issued for, not re-requested here — RFC
// 9396 marks authorization_details OPTIONAL in the token response when the
// credential was requested via scope, but we return it anyway so the
// holder learns every credential_configuration_id its scope granted,
// rather than just the one it already knows. A code issued for a
// credential offer instead grants that offer's authorization_details, and
// redeems the offer.
func (ci *CredentialIssuer) ExchangeCode(code, clientId, redirectUri string) (*protocol.TokenResponse, error) {
	_, err := ci.assertClient(clientId, redirectUri)
	if err != nil {
		return nil, err
	}

	session, err := ci.sessions.RedeemCode(code)
	if err != nil {
		return nil, err
	}
	if session.ClientId != clientId || session.RedirectUri != redirectUri {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidGrant, "authorization code was not issued for this client/redirect_uri")
	}

	authorizationDetails := NewAuthorizationDetails(ci.cfg.CredentialConfigurationIdsForScope(session.Scope))
	if session.OfferId != "" {
		offer, err := ci.offers.Take(session.OfferId)
		if err != nil {
			return nil, protocol.NewErrorResponse(protocol.ErrorInvalidGrant, "%v", err)
		}
		authorizationDetails = offer.AuthorizationDetails
	}
	return ci.issueTokens(session.Subject, session.VaultToken, nil, clientId, redirectUri, session.Scope, authorizationDetails)
}

// ExchangePreAuthorizedCode redeems code, a credential offer's
// pre-authorized code, for an access token (OID4VCI §6.1) for the offer's
// target user, granting the offer's authorization_details — no login
// involved. The offer's transaction code, if it has one, must match txCode;
// it's checked before anything is consumed, so a wrong one doesn't burn
// the code. The offer is then redeemed once, and the code unwrapped into
// the claims snapshot it wraps, which backs the session. clientId is
// optional — the issuer supports anonymous access — but must name a
// registered client when given, binding the session to it.
func (ci *CredentialIssuer) ExchangePreAuthorizedCode(code, txCode, clientId string) (*protocol.TokenResponse, error) {
	if _, ok := ci.clients[clientId]; clientId != "" && !ok {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidClient, "unknown client %q", clientId)
	}

	offer, err := ci.offers.ByPreAuthorizedCode(code)
	if err != nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidGrant, "%v", err)
	}

	// Check the transaction code: missing is a malformed request, wrong an
	// invalid grant (OID4VCI §6.3)
	if offer.TxCode != "" && txCode == "" {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "invalid tx_code: required by this offer")
	}
	if offer.TxCode != "" && subtle.ConstantTimeCompare([]byte(txCode), []byte(offer.TxCode)) != 1 {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidGrant, "invalid tx_code")
	}

	// Redeem the offer and its code
	if _, err := ci.offers.Take(offer.OfferId); err != nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidGrant, "%v", err)
	}
	claims, err := vault.NewAuthorizationAccessor().UnwrapPreAuthorizedCode(code)
	if err != nil {
		return nil, err
	}

	return ci.issueTokens(offer.TargetUser, nil, claims, clientId, "", "", offer.AuthorizationDetails)
}

// IssueCredential is the Credential Endpoint's core logic: it resolves
// credentialIdentifier to a credential_configuration_id the access token
// was actually granted (AuthorizedCredentialConfigurationId), verifies
// proofJwt proves possession of a holder key (VerifyKeyProof), and builds a
// credential binding that key, naming the configuration's declared claims,
// sourced from the holder's own Vault KV data — an SD-JWT VC for
// dc+sd-jwt, or a jwt_vc_json credential for jwt_vc_json.
func (ci *CredentialIssuer) IssueCredential(accessToken, credentialIdentifier, proofJwt string) (string, error) {
	session, err := ci.sessions.Session(accessToken)
	if err != nil {
		return "", err
	}

	configId, err := ci.AuthorizedCredentialConfigurationId(accessToken, credentialIdentifier)
	if err != nil {
		return "", err
	}
	config, ok := ci.cfg.CredentialConfigurationById(configId)
	if !ok {
		return "", fmt.Errorf("credential configuration %q not found", configId)
	}

	holderKey, err := ci.VerifyKeyProof(session.ClientId, proofJwt)
	if err != nil {
		return "", err
	}

	subjectClaims, err := ci.subjectClaims(session, config)
	if err != nil {
		return "", err
	}

	signingKey := jose.SigningKey{Algorithm: jose.ES256, Key: ci.signer}
	switch config.Format {
	case "dc+sd-jwt":
		builder, err := sdjwt.NewBuilder(config.Vct, signingKey)
		if err != nil {
			return "", err
		}
		builder.WithIssuer(ci.Issuer).WithSubject(session.Subject).WithHolderBinding(*holderKey)
		for _, name := range config.Claims {
			value, ok := subjectClaims[name]
			if !ok {
				return "", protocol.NewErrorResponse(protocol.ErrorCredentialRequestDenied, "claim %q declared for %q not found for subject %q", name, configId, session.Subject)
			}
			builder.WithDisclosableClaim(name, value)
		}
		return builder.Build()

	case "jwt_vc_json":
		builder, err := jwtvc.NewBuilder(config.Vct, signingKey)
		if err != nil {
			return "", err
		}
		builder.WithIssuer(ci.Issuer).WithSubject(session.Subject).WithHolderBinding(*holderKey)
		for _, name := range config.Claims {
			value, ok := subjectClaims[name]
			if !ok {
				return "", protocol.NewErrorResponse(protocol.ErrorCredentialRequestDenied, "claim %q declared for %q not found for subject %q", name, configId, session.Subject)
			}
			builder.WithClaim(name, value)
		}
		return builder.Build()

	default:
		return "", fmt.Errorf("credential format %q is not supported at this endpoint", config.Format)
	}
}

// IssueNonce mints a fresh, single-use c_nonce (OID4VCI's Nonce Endpoint),
// required to bind a holder's next key-proof JWT to this specific request.
func (ci *CredentialIssuer) IssueNonce() (string, error) {
	return ci.nonces.Issue()
}

// Logout revokes accessToken's underlying Vault token and removes its
// session, ending the holder's Vault-side session immediately rather than
// letting it linger until the access token's natural expiry.
func (ci *CredentialIssuer) Logout(accessToken string) error {
	session, err := ci.sessions.RevokeAccessToken(accessToken)
	if err != nil {
		return err
	}
	if session.VaultToken == nil {
		return nil
	}
	return vault.RevokeToken(session.VaultToken.Token)
}

// RefreshAccessToken redeems refreshToken for a new access token and a
// rotated refresh token (RFC 6749 §6), re-validating against the same
// client the original grant was issued to, and carries forward the same
// authorization_details the original grant was issued.
func (ci *CredentialIssuer) RefreshAccessToken(refreshToken, clientId string) (*protocol.TokenResponse, error) {
	session, err := ci.sessions.RedeemRefreshToken(refreshToken)
	if err != nil {
		return nil, err
	}
	if session.ClientId != clientId {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidGrant, "refresh token was not issued for this client")
	}

	return ci.issueTokens(session.Subject, session.VaultToken, session.Claims, clientId, session.RedirectUri, session.Scope, session.AuthorizationDetails)
}

// ReadSubjectsEntityClaims resolves accessToken back to the Vault token it
// was issued alongside, and reads the holder's own Identity entity
// properties.
func (ci *CredentialIssuer) ReadSubjectsEntityClaims(accessToken string) (*vault.Entity, error) {
	session, err := ci.sessions.Session(accessToken)
	if err != nil {
		return nil, err
	}
	vaultToken, err := session.requireVaultToken()
	if err != nil {
		return nil, err
	}
	return vault.NewEntityAccessor().Entity(vaultToken, session.Subject)
}

// ResolveCredentialOffer returns the Credential Offer (OID4VCI §4.1.1)
// whose credential_offer_uri ends in nonce (OID4VCI §4.1.3). Resolving an
// offer doesn't consume it.
func (ci *CredentialIssuer) ResolveCredentialOffer(nonce string) (*protocol.CredentialOffer, error) {
	offer, err := ci.offers.ByNonce(nonce)
	if err != nil {
		return nil, err
	}
	return &offer.CredentialOffer, nil
}

// UserInfo returns the UserInfo claims (OIDC Core §5.3) for accessToken's
// holder: their Vault Identity entity metadata, plus sub and — when
// accessToken's scope includes "profile" — preferred_username, both the
// holder's username, overriding any same-named metadata.
func (ci *CredentialIssuer) UserInfo(accessToken string) (map[string]any, error) {
	session, err := ci.sessions.Session(accessToken)
	if err != nil {
		return nil, err
	}

	vaultToken, err := session.requireVaultToken()
	if err != nil {
		return nil, err
	}
	entity, err := vault.NewEntityAccessor().Entity(vaultToken, session.Subject)
	if err != nil {
		return nil, err
	}
	claims := make(map[string]any, len(entity.Metadata)+2)
	for name, value := range entity.Metadata {
		claims[name] = value
	}

	claims["sub"] = session.Subject
	if slices.Contains(strings.Fields(session.Scope), "profile") {
		claims["preferred_username"] = session.Subject
	}
	return claims, nil
}

// ValidateAuthorizationRequest rejects an /authorize request up front —
// before a login form is ever shown — when its client_id/redirect_uri
// don't match a registered client (see ValidateRedirectUri) or its
// response_type isn't supported.
func (ci *CredentialIssuer) ValidateAuthorizationRequest(clientId, redirectUri, responseType string) error {
	if err := ci.ValidateRedirectUri(clientId, redirectUri); err != nil {
		return err
	}
	if responseType != "code" {
		return protocol.NewErrorResponse(protocol.ErrorUnsupportedResponseType, "unsupported response_type %q", responseType)
	}
	return nil
}

// ValidateRedirectUri rejects an /authorize request whose
// client_id/redirect_uri don't match a registered client. Only once this
// passes may errors be reported by redirecting to redirectUri (RFC 6749
// §4.1.2.1), so we never redirect to an uncontrolled URI.
func (ci *CredentialIssuer) ValidateRedirectUri(clientId, redirectUri string) error {
	_, err := ci.assertClient(clientId, redirectUri)
	return err
}

// VerifyKeyProof verifies proofJwt — a holder's self-signed OID4VCI
// key-proof JWT (§8.2.1.1), embedding its own public key in its header —
// was issued by clientId for ci's issuer identity — with no iss at all for
// an anonymous session (empty clientId; OID4VCI Appendix F.1) — and
// consumes the nonce it names (single-use, anti-replay). Returns the
// public key the holder
// proved possession of, for binding into the resulting credential's "cnf"
// claim.
func (ci *CredentialIssuer) VerifyKeyProof(clientId, proofJwt string) (*jose.JSONWebKey, error) {
	token, err := jwt.ParseSigned(proofJwt, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidProof, "parse key proof: %v", err)
	}
	if len(token.Headers) != 1 || token.Headers[0].JSONWebKey == nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidProof, "key proof: missing embedded jwk")
	}
	if token.Headers[0].ExtraHeaders[jose.HeaderType] != protocol.KeyProofType {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidProof, "key proof: unexpected typ %q", token.Headers[0].ExtraHeaders[jose.HeaderType])
	}
	holderKey := token.Headers[0].JSONWebKey

	var claims protocol.KeyProofClaims
	if err := token.Claims(holderKey.Key, &claims); err != nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidProof, "verify key proof: %v", err)
	}
	if err := claims.Validate(jwt.Expected{Issuer: clientId, AnyAudience: jwt.Audience{ci.Issuer}, Time: time.Now()}); err != nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidProof, "verify key proof: %v", err)
	}
	if clientId == "" && claims.Issuer != "" {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidProof, "verify key proof: iss must be omitted for an anonymous session")
	}
	if err := ci.nonces.Consume(claims.Nonce); err != nil {
		return nil, fmt.Errorf("verify key proof: %w", err)
	}

	return holderKey, nil
}

// Client ===============================================================================================================

// Client is a public OAuth 2.0 client registered with this authorization
// server (RFC 6749 §2.1) — the role a holder wallet plays, which can't be
// expected to hold a secret. This is this service's own client registry,
// distinct from Vault's identity/oidc/client: fronting Vault means client
// registration becomes this service's concern too, not Vault's. Compare
// OAuthClient, the client side of the same protocol.
type Client struct {
	Id          string
	RedirectUri string
}

// NewClient constructs a Client.
func NewClient(id, redirectUri string) *Client {
	return &Client{
		Id:          id,
		RedirectUri: redirectUri,
	}
}

// Private -------------------------------------------------------------------------------------------------------------

// assertClient resolves clientId and checks redirectUri against its registration.
func (ci *CredentialIssuer) assertClient(clientId, redirectUri string) (*Client, error) {
	client, ok := ci.clients[clientId]
	if !ok {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidClient, "unknown client %q", clientId)
	}
	if client.RedirectUri != redirectUri {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "redirect_uri does not match client %q's registration", clientId)
	}
	return client, nil
}

// createCredentialOffer creates CreateCredentialOffer's offer for creator,
// whose own Vault token vaultToken Vault decides with.
func (ci *CredentialIssuer) createCredentialOffer(creator string, vaultToken *vault.AccessToken, credentialConfigurationId, targetUser string, preAuth, txCode bool) (*protocol.CredentialOfferURI, error) {
	if txCode && !preAuth {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "a tx_code requires a pre-authorized offer")
	}
	config, ok := ci.cfg.CredentialConfigurationById(credentialConfigurationId)
	if !ok {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "credential configuration %q not found", credentialConfigurationId)
	}
	if targetUser == "" {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "a credential offer requires a target user")
	}

	// Ask Vault whether the caller may create this offer
	path := vault.OfferPermissionPath(targetUser, credentialConfigurationId)
	capabilities, err := vault.NewAuthorizationAccessor().Capabilities(vaultToken, path)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(capabilities, "create") {
		return nil, protocol.NewErrorResponse(protocol.ErrorInsufficientScope, "not permitted to create a %q credential offer for %q", credentialConfigurationId, targetUser)
	}

	// Create the offer with its grant
	offer, err := NewOfferState(ci.Issuer, []string{credentialConfigurationId}, targetUser, creator, offerTTL)
	if err != nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "%v", err)
	}
	offer.WithAuthorizationDetails(NewAuthorizationDetails([]string{credentialConfigurationId}))
	if !preAuth {
		offer.WithAuthorizationCodeGrant()
	} else if err := ci.withPreAuthorizedCodeGrant(offer, vaultToken, config, txCode); err != nil {
		return nil, err
	}
	ci.offers.Put(offer)

	offerURI := protocol.NewCredentialOfferURI(ci.Issuer+"/credential-offer", offer.Nonce)
	offerURI.TxCode = offer.TxCode
	return offerURI, nil
}

// issueTokens mints a fresh access token, refresh token, and — when scope
// includes "openid" — id_token for subject/clientId/redirectUri/scope,
// bound to vaultToken and granting authorizationDetails: the shared
// minting logic behind ExchangeCode, ExchangePreAuthorizedCode, and
// RefreshAccessToken.
func (ci *CredentialIssuer) issueTokens(subject string, vaultToken *vault.AccessToken, claims map[string]any, clientId, redirectUri, scope string, authorizationDetails []protocol.AuthorizationDetail) (*protocol.TokenResponse, error) {
	accessSession := NewSession(subject, vaultToken, clientId, redirectUri, scope, tokenTTL).
		WithClaims(claims).
		WithAuthorizationDetails(authorizationDetails)
	accessToken, err := ci.sessions.IssueAccessToken(accessSession)
	if err != nil {
		return nil, err
	}

	refreshSession := NewSession(subject, vaultToken, clientId, redirectUri, scope, refreshTokenTTL).
		WithClaims(claims).
		WithAuthorizationDetails(authorizationDetails)
	refreshToken, err := ci.sessions.IssueRefreshToken(refreshSession)
	if err != nil {
		return nil, err
	}

	// Sign an id_token, if openid was requested
	var idToken string
	if slices.Contains(strings.Fields(scope), "openid") {
		if idToken, err = ci.signIdToken(subject, clientId, scope); err != nil {
			return nil, err
		}
	}

	return protocol.NewTokenResponse(accessToken, refreshToken, idToken, tokenTTL, authorizationDetails), nil
}

// signIdToken builds and signs a minimal OIDC id_token for subject,
// audienced to clientId — carrying subject as preferred_username too when
// scope includes "profile" (OIDC Core §5.4).
func (ci *CredentialIssuer) signIdToken(subject, clientId, scope string) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: ci.signer}, &jose.SignerOptions{})
	if err != nil {
		return "", fmt.Errorf("build id_token signer: %w", err)
	}

	claims := protocol.NewIdTokenClaims(ci.Issuer, subject, clientId, tokenTTL)
	if slices.Contains(strings.Fields(scope), "profile") {
		claims.PreferredUsername = subject
	}
	idToken, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("sign id_token: %w", err)
	}
	return idToken, nil
}

// subjectClaims returns the claim values for session's subject's config
// credential: session's claims snapshot, when it has one, or otherwise
// read through config's claims mapper, authenticated as session's Vault
// token.
func (ci *CredentialIssuer) subjectClaims(session *Session, config co.CredentialConfig) (map[string]any, error) {
	if session.Claims != nil {
		return session.Claims, nil
	}
	accessor, err := newCredentialClaimsAccessor(config.ClaimsMapper, ci.cfg.Databases)
	if err != nil {
		return nil, fmt.Errorf("credential configuration %q: %w", config.Id, err)
	}
	vaultToken, err := session.requireVaultToken()
	if err != nil {
		return nil, err
	}
	return accessor.ReadClaims(vaultToken, session.Subject)
}

// withPreAuthorizedCodeGrant adds a pre-authorized_code grant to offer: a
// code wrapping a snapshot of offer's target user's claims, read through
// config's claims mapper authenticated as the creator's vaultToken, and —
// with txCode — a generated transaction code.
func (ci *CredentialIssuer) withPreAuthorizedCodeGrant(offer *OfferState, vaultToken *vault.AccessToken, config co.CredentialConfig, txCode bool) error {
	accessor, err := newCredentialClaimsAccessor(config.ClaimsMapper, ci.cfg.Databases)
	if err != nil {
		return fmt.Errorf("credential configuration %q: %w", config.Id, err)
	}

	// Snapshot the claims with the creator's token
	claims, err := accessor.ReadClaims(vaultToken, offer.TargetUser)
	if vault.IsPermissionDenied(err) {
		return protocol.NewErrorResponse(protocol.ErrorInsufficientScope, "not permitted to read the offered claims: %v", err)
	}
	if err != nil {
		return err
	}
	code, err := vault.NewAuthorizationAccessor().WrapPreAuthorizedClaims(vaultToken, claims, offerTTL)
	if err != nil {
		return err
	}

	var transactionCode string
	if txCode {
		if transactionCode, err = newTxCode(); err != nil {
			return err
		}
	}
	offer.WithPreAuthorizedCodeGrant(code, transactionCode)
	return nil
}

// Functions ---------------------------------------------------------------------------------------------------------

// NewAuthorizationDetails builds one openid_credential AuthorizationDetail
// per credential configuration id, each with a single
// credential_identifier derived by appending "_0000" to the configuration
// id — this service's one Vault Identity entity per credential subject
// (see AGENTS.md) means there's exactly one Credential Dataset per
// configuration per subject, so a fixed suffix is enough to name it.
func NewAuthorizationDetails(credentialConfigurationIds []string) []protocol.AuthorizationDetail {
	details := make([]protocol.AuthorizationDetail, len(credentialConfigurationIds))
	for i, id := range credentialConfigurationIds {
		details[i] = protocol.NewAuthorizationDetail(protocol.AuthorizationDetailTypeOpenIdCredential, id, []string{id + "_0000"})
	}
	return details
}
