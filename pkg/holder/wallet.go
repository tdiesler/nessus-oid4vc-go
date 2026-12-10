package holder

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/dcql"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// Holder =================================================================================================================

// Wallet is the holder's handle on one issuer's user — resolved from
// WalletState at load time, alias falling back to the holder's default
// issuer and username falling back to the issuer's default user — used to
// drive and persist every CLI operation against that issuer and user.
type Wallet struct {
	state    *WalletState
	issuer   *Issuer
	username string
}

// NewWallet loads the holder's wallet state from its config and resolves the target issuer and username.
func NewWallet(iss, username string) (*Wallet, error) {

	state, err := LoadWalletState()
	if err != nil {
		return nil, err
	}

	issuer, err := resolveIssuer(state, iss)
	if err != nil {
		return nil, err
	}

	if username == "" {
		username = issuer.DefaultUser
	}
	if username == "" {
		return nil, fmt.Errorf("no user specified and issuer %q has no default user", issuer.Alias)
	}

	return &Wallet{state: state, issuer: issuer, username: username}, nil
}

// NewIssuerWallet loads the holder's wallet state from its config and
// resolves the target issuer only, leaving the username unset — for a
// Login that adopts whichever user the issuer authenticates.
func NewIssuerWallet(iss string) (*Wallet, error) {
	state, err := LoadWalletState()
	if err != nil {
		return nil, err
	}

	issuer, err := resolveIssuer(state, iss)
	if err != nil {
		return nil, err
	}

	return &Wallet{state: state, issuer: issuer}, nil
}

// CreateKey generates an ES256 holder key for h's user against h's issuer,
// named name if given, or auto-derived otherwise. Returns the key's ID.
func (w *Wallet) CreateKey(name string) (string, error) {
	conn := w.connectionOrNew(w.username)

	kid, err := conn.AddHolderKey(name)
	if err != nil {
		return "", err
	}

	if err = w.Save(); err != nil {
		return "", err
	}
	return kid, nil
}

// CreateOffer has the issuer create a credential offer for
// credentialConfigurationId, bound to targetUser, authenticated as h's
// user — who must hold a session with the issuer's offer-creation
// privilege; the target user needs no session. The offer itself stays with
// the issuer: Keycloak's create-credential-offer endpoint (OID4VCI leaves
// offer creation to the issuer) answers with a CredentialOfferURI
// referencing it, shaped by responseType — one of the OfferResponse*
// values, OfferResponseUri when empty. That reference is delivered to
// targetUser's wallet — appended to targetUser's connection's received
// CredentialOfferURIs — as if targetUser had scanned its QR code;
// fetching and redeeming it are separate steps. An OfferResponseQr
// response carries no reference beyond its PNG, so nothing is stored for
// it. With preAuth set, the offer carries a pre-authorized_code grant,
// redeemable without the target user ever logging in; otherwise it
// carries an authorization_code grant. With txCode also set, the issuer
// generates a tx_code that must accompany a pre-authorized offer's
// redemption; it's returned for out-of-band delivery to the target user,
// not stored in the target user's wallet. Refreshes the session's token
// first if it's near expiry, the same as GetCredential.
func (w *Wallet) CreateOffer(credentialConfigurationId, targetUser string, preAuth, txCode bool, responseType string) (*protocol.CredentialOfferURI, error) {
	if credentialConfigurationId == "" {
		return nil, fmt.Errorf("a credential configuration id is required")
	}
	if targetUser == "" {
		return nil, fmt.Errorf("a target user is required")
	}
	if txCode && !preAuth {
		return nil, fmt.Errorf("a tx_code requires a pre-authorized offer")
	}
	if responseType == "" {
		responseType = protocol.OfferResponseUri
	}
	switch responseType {
	case protocol.OfferResponseQr, protocol.OfferResponseUri, protocol.OfferResponseUriQr:
	default:
		return nil, fmt.Errorf("unknown offer response type %q", responseType)
	}

	conn, err := w.activeSession()
	if err != nil {
		return nil, err
	}

	endpoint := w.issuer.IssuerURL + "/protocol/oid4vc/create-credential-offer"
	offer, err := createCredentialOffer(endpoint, conn.Token.AccessToken, credentialConfigurationId, targetUser, preAuth, txCode, responseType)
	if err != nil {
		return nil, err
	}

	// Deliver the offer reference to the target user's wallet
	if offer.OfferLink() != "" {
		received := protocol.NewCredentialOfferURI(offer.Issuer, offer.Nonce)
		w.connectionOrNew(targetUser).AddCredentialOfferURI(received)
		if err = w.Save(); err != nil {
			return nil, err
		}
	}
	return offer, nil
}

// GetCredential fetches a credential for h's user from h's issuer, naming
// it by credentialIdentifier (from authorization_details captured at
// login), proving possession of the holder key named key — or h's user's
// default key. Refreshes the session's token first if it's near expiry and
// a refresh token is available, failing clearly instead if not. Stores and
// returns the issued credential.
func (w *Wallet) GetCredential(key, credentialIdentifier string) (string, error) {
	if credentialIdentifier == "" {
		return "", fmt.Errorf("either a credential identifier is required")
	}

	conn, err := w.activeSession()
	if err != nil {
		return "", err
	}

	holderKey, err := conn.HolderKey(key)
	if err != nil {
		return "", err
	}

	vc, err := w.issueCredential(conn, holderKey, conn.Token.AccessToken, credentialIdentifier)
	if err != nil {
		return "", err
	}

	if err = w.Save(); err != nil {
		return "", err
	}
	return vc, nil
}

// GetOffer fetches the Credential Offer referenced by the CredentialOfferURI
// at index n — 1-based, in Issuer.CredentialOfferURIs' order across all of
// h's issuer's users, independent of h's own user — and replaces that
// CredentialOfferURI with the fetched offer in its holding user's wallet.
// With n of 0, the one CredentialOfferURI held is selected, failing if
// there isn't exactly one. Returns the holding user and the fetched offer.
func (w *Wallet) GetOffer(n int) (string, *protocol.CredentialOffer, error) {
	held, err := selectHeld(w.issuer.CredentialOfferURIs(), n, "credential offer uri")
	if err != nil {
		return "", nil, err
	}

	offer, err := fetchCredentialOffer(held.Value.OfferURI())
	if err != nil {
		return "", nil, err
	}

	w.issuer.Users[held.Username].ReplaceCredentialOfferURI(held.Value, offer)
	if err = w.Save(); err != nil {
		return "", nil, err
	}
	return held.Username, offer, nil
}

// GetOfferCredential redeems the CredentialOffer at index n — 1-based, in
// Issuer.CredentialOffers' order across all of h's issuer's users,
// independent of h's own user; with n of 0, the one CredentialOffer held
// — for a credential issued to its holding user, proving possession of
// that user's holder key named key, or their default key. The offer's
// grant decides how the access token is obtained:
//
//   - pre-authorized_code: exchanged at the token endpoint, with txCode
//     when the offer requires one, without any login — anonymously, where
//     the issuer supports it (see TokenEndpointAccessor).
//   - authorization_code: the holding user logs in — headlessly with
//     password, or via the system browser with browser set — requesting
//     the offered configuration's scope and passing the offer's
//     issuer_state, failing if the issuer authenticates anyone else.
//
// Either way, the resulting session is stored for the holding user, who
// becomes the issuer's current user.
//
// The credential requested is the first credential identifier the token
// response's authorization_details names. The issued credential is stored
// under that identifier and the offer removed from the holding user's
// wallet. Returns the holding user, the credential identifier, and the
// credential.
func (w *Wallet) GetOfferCredential(n int, key, txCode string, browser bool, password string) (string, string, string, error) {
	held, err := selectHeld(w.issuer.CredentialOffers(), n, "credential offer")
	if err != nil {
		return "", "", "", err
	}
	username, offer := held.Username, held.Value
	conn := w.issuer.Users[username]

	if offer.CredentialIssuer != w.issuer.IssuerURL {
		return "", "", "", fmt.Errorf("credential offer is from %q, not issuer %q", offer.CredentialIssuer, w.issuer.Alias)
	}
	if len(offer.CredentialConfigurationIds) == 0 {
		return "", "", "", fmt.Errorf("credential offer names no credential configuration")
	}

	holderKey, err := conn.HolderKey(key)
	if err != nil {
		return "", "", "", fmt.Errorf("holder key for %q: %w", username, err)
	}

	clientId := conn.ClientId
	if clientId == "" {
		clientId = w.issuer.DefaultClient
	}

	// Obtain an access token through the offer's grant
	var token *Token
	var authDetails []protocol.AuthorizationDetail
	switch grants := offer.Grants; {
	case grants.PreAuthorizedCode != nil:
		token, authDetails, err = w.redeemPreAuthorizedCode(clientId, grants.PreAuthorizedCode, txCode)
	case grants.AuthorizationCode != nil:
		token, authDetails, err = w.redeemAuthorizationCode(username, clientId, offer, browser, password)
	default:
		err = fmt.Errorf("credential offer carries no supported grant")
	}
	if err != nil {
		return "", "", "", err
	}

	// Store the session for the holding user, who becomes current
	conn.WithToken(token)
	conn.AuthorizationDetails = authDetails
	w.issuer.DefaultUser = username

	credentialIdentifier := firstCredentialIdentifier(authDetails)
	if credentialIdentifier == "" {
		return "", "", "", fmt.Errorf("token response names no credential identifier")
	}

	vc, err := w.issueCredential(conn, holderKey, token.AccessToken, credentialIdentifier)
	if err != nil {
		return "", "", "", err
	}

	conn.RemoveCredentialOffer(offer)
	if err = w.Save(); err != nil {
		return "", "", "", err
	}
	return username, credentialIdentifier, vc, nil
}

// Issuer returns the Issuer h was resolved against.
func (w *Wallet) Issuer() *Issuer {
	return w.issuer
}

// Login authenticates against h's issuer via the Authorization Code grant
// — browser-driven, either headlessly as h's user with password or
// interactively via the system browser — at clientId, defaulting to the
// issuer's default client, requesting scope plus "openid" and "profile".
// The logged-in user is the resulting id_token's preferred_username: it
// must match h's user, when set, and becomes h's user otherwise. The session is stored
// for that user, who becomes the issuer's current user.
func (w *Wallet) Login(clientId, scope string, browser bool, password string) error {
	if clientId == "" {
		clientId = w.issuer.DefaultClient
	}
	if clientId == "" {
		return fmt.Errorf("no client specified and issuer %q has no default client", w.issuer.Alias)
	}
	if !browser && w.username == "" {
		return fmt.Errorf("headless login requires a username")
	}

	username, token, authDetails, err := w.authorizationCodeLogin(w.username, clientId, scope, nil, "", browser, password)
	if err != nil {
		return err
	}
	w.username = username

	// Store the session for the logged-in user
	conn, ok := w.issuer.Users[w.username]
	if !ok {
		conn = NewConnection(clientId)
		w.issuer.Users[w.username] = conn
	}
	conn.WithToken(token)
	conn.AuthorizationDetails = authDetails
	w.issuer.DefaultUser = w.username

	return w.Save()
}

// Logout ends h's user's session against h's issuer. Reports whether a
// session actually existed to end.
func (w *Wallet) Logout() (bool, error) {
	conn, ok := w.issuer.Users[w.username]
	if !ok || conn.Token == nil {
		return false, nil
	}

	metadata, err := discoverMetadata(w.issuer.IssuerURL)
	if err != nil {
		return false, err
	}
	switch {
	case metadata.EndSessionEndpoint != "":
		err = endSession(metadata.EndSessionEndpoint, conn.ClientId, conn.Token)
	case metadata.RevocationEndpoint != "":
		err = revokeToken(metadata.RevocationEndpoint, conn.ClientId, conn.Token.AccessToken)
	}
	if err != nil {
		return false, err
	}

	conn.Token = nil
	if err := w.Save(); err != nil {
		return false, err
	}
	return true, nil
}

// Present answers the OpenID4VP presentation request requestUrl — an
// openid4vp:// request, or a verifier's http(s) request endpoint handing
// out a fresh one — signed by a verifier whose certificate the wallet's
// verifier trust anchors certify, with credentials h's user holds with h's issuer: for
// each credential query the request's DCQL query asks for, the first
// matching credential — an SD-JWT VC disclosing only the requested claims
// — bound to the request with the holder key its cnf claim names, POSTed
// to the request's response_uri. When the verifier answers with a
// credential offer as its redirect_uri, the offer goes into h's user's
// wallet, as a received offer does. Returns what it presented, the
// received offer, if any, and a boarding gate's decision to board.
func (w *Wallet) Present(requestUrl string) (*PresentationSummary, error) {
	requestUrl, err := resolvePresentationRequest(requestUrl)
	if err != nil {
		return nil, err
	}
	roots, err := loadVerifierTrustAnchors()
	if err != nil {
		return nil, err
	}
	request, verifierCert, err := verifyPresentationRequest(requestUrl, roots)
	if err != nil {
		return nil, err
	}
	conn, ok := w.issuer.Users[w.username]
	if !ok {
		return nil, fmt.Errorf("no credentials for %q with issuer %q", w.username, w.issuer.Alias)
	}

	// Select the requested credentials among those held
	var held []*dcql.Credential
	identifiers := map[*dcql.Credential]string{}
	for identifier, raw := range conn.Credentials {
		credential, err := dcql.NewCredential(raw)
		if err != nil {
			return nil, fmt.Errorf("credential %q: %w", identifier, err)
		}
		held = append(held, credential)
		identifiers[credential] = identifier
	}
	selections, err := dcql.Select(request.DcqlQuery, held)
	if err != nil {
		return nil, err
	}

	// Present each, bound to the request with its holder key
	vpToken := map[string][]string{}
	var presented []PresentedCredential
	for _, id := range slices.Sorted(maps.Keys(selections)) {
		selection := selections[id]
		holderKey, err := holderKeyFor(selection.Credential, conn.Keys)
		if err != nil {
			return nil, fmt.Errorf("credential %q: %w", identifiers[selection.Credential], err)
		}
		presentation, err := buildPresentation(selection, holderKey, request.ClientId, request.Nonce)
		if err != nil {
			return nil, err
		}
		vpToken[id] = []string{presentation}
		presented = append(presented, NewPresentedCredential(id, identifiers[selection.Credential], selection))
	}
	answer, err := postPresentationResponse(request.ResponseUri, protocol.NewPresentationResponse(vpToken, request.State))
	if err != nil {
		return nil, err
	}

	summary := NewPresentationSummary(request.ClientId, verifierCert.Subject.CommonName, request.DcqlQuery, presented)
	summary.Board = answer.Board

	// Keep an offer the verifier redirects to
	if !strings.HasPrefix(answer.RedirectUri, "openid-credential-offer:") {
		return summary, nil
	}
	offer, err := protocol.ParseCredentialOfferLink(answer.RedirectUri)
	if err != nil {
		return nil, err
	}
	conn.AddCredentialOfferURI(offer)
	if err := w.Save(); err != nil {
		return nil, err
	}
	summary.Offer = offer
	return summary, nil
}

// Save persists h's issuer back to the holder.
func (w *Wallet) Save() error {
	return w.state.SaveWalletState(w.issuer.Alias)
}

// Username returns the username h was resolved against.
func (w *Wallet) Username() string {
	return w.username
}

// Private -----------------------------------------------------------------------------------------------------------

// activeSession returns h's user's Connection, requiring it to hold a
// session token. Refreshes the token first if it's near expiry and a
// refresh token is available, failing clearly instead if not.
func (w *Wallet) activeSession() (*Connection, error) {
	conn, ok := w.issuer.Users[w.username]
	if !ok || conn.Token == nil {
		iss := w.issuer.Alias
		return nil, fmt.Errorf("no active session for %q with issuer %q; run login first", w.username, iss)
	}

	if conn.Token.ExpiresWithin(30 * time.Second) {
		if conn.Token.RefreshToken == "" {
			return nil, fmt.Errorf("access token expired; run 'oid4vc login' again")
		}
		if err := w.refreshSession(conn); err != nil {
			return nil, err
		}
	}
	return conn, nil
}

// authorizationCodeLogin logs in against h's issuer via the Authorization
// Code grant at clientId, requesting scope plus "openid" and "profile",
// and the credentials authorizationDetails names when non-empty, passing
// issuerState when non-empty — headlessly as username with
// password, or via the system browser with browser set — and exchanges the
// resulting code for tokens. Returns the logged-in user: the verified
// id_token's preferred_username, which must match username when set.
func (w *Wallet) authorizationCodeLogin(username, clientId, scope string, authorizationDetails []protocol.AuthorizationDetail, issuerState string, browser bool, password string) (string, *Token, []protocol.AuthorizationDetail, error) {
	if w.issuer.RedirectUri == "" {
		return "", nil, nil, fmt.Errorf("issuer %q has no redirectUri configured", w.issuer.Alias)
	}

	metadata, err := discoverMetadata(w.issuer.IssuerURL)
	if err != nil {
		return "", nil, nil, err
	}

	// Log in and exchange the resulting code for tokens
	authRequest := protocol.NewAuthorizationRequest(metadata.AuthorizationEndpoint, clientId).
		WithRedirectUri(w.issuer.RedirectUri).
		WithScope(loginScope(scope)).
		WithAuthorizationDetails(authorizationDetails...).
		WithIssuerState(issuerState)
	browserLogin := NewBrowserLogin(authRequest)
	var code string
	if browser {
		code, err = browserLogin.Interactive()
	} else {
		code, err = browserLogin.Headless(username, password)
	}
	if err != nil {
		return "", nil, nil, err
	}

	tokenEndpoint, err := newTokenEndpointAccessor(w.issuer.Type)
	if err != nil {
		return "", nil, nil, err
	}
	token, authDetails, idToken, err := tokenEndpoint.ExchangeAuthorizationCode(metadata.TokenEndpoint, clientId, code, w.issuer.RedirectUri)
	if err != nil {
		return "", nil, nil, err
	}

	// Identify the logged-in user
	claims, err := verifyIdToken(metadata, clientId, idToken)
	if err != nil {
		return "", nil, nil, err
	}
	loggedIn, err := loggedInUser(claims, username)
	if err != nil {
		return "", nil, nil, err
	}
	return loggedIn, token, authDetails, nil
}

// connectionOrNew returns username's Connection with h's issuer, creating
// and registering one against h's issuer's default client if none exists
// yet.
func (w *Wallet) connectionOrNew(username string) *Connection {
	conn, ok := w.issuer.Users[username]
	if !ok {
		conn = NewConnection(w.issuer.DefaultClient)
		w.issuer.Users[username] = conn
	}
	return conn
}

// issueCredential requests the credential named credentialIdentifier from
// h's issuer with accessToken, proving possession of holderKey, and stores
// it with conn. The caller persists the wallet.
func (w *Wallet) issueCredential(conn *Connection, holderKey jose.JSONWebKey, accessToken, credentialIdentifier string) (string, error) {
	metadata, err := discoverCredentialIssuerMetadata(w.issuer.IssuerURL)
	if err != nil {
		return "", err
	}

	cNonce, err := fetchNonce(metadata.NonceEndpoint, accessToken)
	if err != nil {
		return "", err
	}

	proofIssuer := conn.ClientId
	if conn.Token != nil && conn.Token.Anonymous {
		proofIssuer = ""
	}
	vc, err := fetchCredential(metadata.CredentialEndpoint, accessToken, proofIssuer, w.issuer.IssuerURL, credentialIdentifier, holderKey, cNonce)
	if err != nil {
		return "", err
	}

	conn.SetCredential(credentialIdentifier, vc)
	return vc, nil
}

// redeemAuthorizationCode logs username in for offer's authorization_code
// grant: requesting the offer's first credential configuration by the
// scope h's issuer publishes for it — or by authorization_details, when it
// publishes none — and passing the grant's issuer_state. The login fails
// if the issuer authenticates anyone but username.
func (w *Wallet) redeemAuthorizationCode(username, clientId string, offer *protocol.CredentialOffer, browser bool, password string) (*Token, []protocol.AuthorizationDetail, error) {
	if !browser && password == "" {
		return nil, nil, fmt.Errorf("authorization_code offer requires a login as %q; pass a password or use the browser", username)
	}

	metadata, err := discoverCredentialIssuerMetadata(w.issuer.IssuerURL)
	if err != nil {
		return nil, nil, err
	}
	configId := offer.CredentialConfigurationIds[0]
	config, ok := metadata.CredentialConfigurationsSupported[configId]
	if !ok {
		return nil, nil, fmt.Errorf("issuer %q publishes no credential configuration %q", w.issuer.Alias, configId)
	}
	var authorizationDetails []protocol.AuthorizationDetail
	if config.Scope == "" {
		authorizationDetails = append(authorizationDetails, protocol.NewAuthorizationDetail(protocol.AuthorizationDetailTypeOpenIdCredential, configId, nil))
	}

	_, token, authDetails, err := w.authorizationCodeLogin(username, clientId, config.Scope, authorizationDetails, offer.Grants.AuthorizationCode.IssuerState, browser, password)
	return token, authDetails, err
}

// redeemPreAuthorizedCode exchanges grant's pre-authorized code at h's
// issuer's token endpoint as clientId, with txCode when grant requires one.
func (w *Wallet) redeemPreAuthorizedCode(clientId string, grant *protocol.PreAuthorizedCodeGrant, txCode string) (*Token, []protocol.AuthorizationDetail, error) {
	if grant.TxCode != nil && txCode == "" {
		return nil, nil, fmt.Errorf("credential offer requires a tx_code")
	}

	metadata, err := discoverMetadata(w.issuer.IssuerURL)
	if err != nil {
		return nil, nil, err
	}
	tokenEndpoint, err := newTokenEndpointAccessor(w.issuer.Type)
	if err != nil {
		return nil, nil, err
	}
	return tokenEndpoint.ExchangePreAuthorizedCode(metadata.TokenEndpoint, clientId, grant.PreAuthorizedCode, txCode)
}

// refreshSession redeems a connection's refresh token for a new one and persists
// the result.
func (w *Wallet) refreshSession(con *Connection) error {
	metadata, err := discoverMetadata(w.issuer.IssuerURL)
	if err != nil {
		return err
	}
	tokenEndpoint, err := newTokenEndpointAccessor(w.issuer.Type)
	if err != nil {
		return err
	}
	refreshed, authDetails, err := tokenEndpoint.RefreshToken(metadata.TokenEndpoint, con.ClientId, con.Token)
	if err != nil {
		return fmt.Errorf("refresh token: %w", err)
	}
	con.WithToken(refreshed)
	con.AuthorizationDetails = authDetails
	return w.Save()
}

// Functions ---------------------------------------------------------------------------------------------------------

// AddIssuer adds issuer to the holder's wallet state under its Alias,
// writing its wallet.<alias>.json, and makes it the default issuer with
// makeDefault, or when no default issuer is configured yet. It refuses an
// alias already configured.
func AddIssuer(issuer *Issuer, makeDefault bool) error {
	return addIssuerToDir(filepath.Join(co.HomeDir(), ".config"), issuer, makeDefault)
}

// CredentialIssuerMetadata fetches issuerAlias's OID4VCI credential issuer
// metadata document, falling back to the holder's default issuer. Unlike
// Wallet's other operations, this is read-only and user-independent, so it
// doesn't go through NewWallet.
func CredentialIssuerMetadata(issuerAlias string) (*protocol.CredentialIssuerMetadata, error) {
	state, err := LoadWalletState()
	if err != nil {
		return nil, err
	}

	issuer, err := resolveIssuer(state, issuerAlias)
	if err != nil {
		return nil, err
	}

	return discoverCredentialIssuerMetadata(issuer.IssuerURL)
}

// CurrentState resolves issuerAlias to a configured issuer, falling back to
// the holder's default issuer, and returns its alias and default user.
func CurrentState(issuerAlias string) (alias, username string, err error) {
	state, err := LoadWalletState()
	if err != nil {
		return "", "", err
	}

	issuer, err := resolveIssuer(state, issuerAlias)
	if err != nil {
		return "", "", err
	}

	return issuer.Alias, issuer.DefaultUser, nil
}

// loggedInUser returns the preferred_username in an id_token's claims,
// failing if it's missing or differs from expected, when set.
func loggedInUser(claims *protocol.IdTokenClaims, expected string) (string, error) {
	username := claims.PreferredUsername
	if username == "" {
		return "", fmt.Errorf("id_token carries no preferred_username")
	}
	if expected != "" && username != expected {
		return "", fmt.Errorf("issuer authenticated %q, not %q; no session stored", username, expected)
	}
	return username, nil
}

// loginScope returns scope with "openid" and "profile" appended where
// missing — needed for the id_token to carry preferred_username.
func loginScope(scope string) string {
	scopes := strings.Fields(scope)
	for _, required := range []string{"openid", "profile"} {
		if !slices.Contains(scopes, required) {
			scopes = append(scopes, required)
		}
	}
	return strings.Join(scopes, " ")
}

// OpenIDConfiguration fetches issuerAlias's OpenID Connect discovery
// document, falling back to the holder's default issuer. Unlike Wallet's
// other operations, this is read-only and user-independent, so it doesn't
// go through NewWallet.
func OpenIDConfiguration(issuerAlias string) (*protocol.AuthorizationServerMetadata, error) {
	state, err := LoadWalletState()
	if err != nil {
		return nil, err
	}

	issuer, err := resolveIssuer(state, issuerAlias)
	if err != nil {
		return nil, err
	}

	return discoverMetadata(issuer.IssuerURL)
}

// OtherIssuer resolves the holder's one other configured issuer — the one
// that isn't currently the default — requiring exactly two issuers to be
// configured, since with any other count there's no single unambiguous
// "other" to switch to.
func OtherIssuer() (string, error) {
	state, err := LoadWalletState()
	if err != nil {
		return "", err
	}
	if state.DefaultIssuer == "" {
		return "", fmt.Errorf("no default issuer configured")
	}
	if len(state.Issuers) != 2 {
		return "", fmt.Errorf("switch issuer: requires exactly 2 configured issuers, found %d", len(state.Issuers))
	}
	for alias := range state.Issuers {
		if alias != state.DefaultIssuer {
			return alias, nil
		}
	}
	return "", fmt.Errorf("no other issuer configured")
}

// selectHeld returns held's item at index n (1-based), or, with n of 0,
// its only item — kind naming the items in errors.
func selectHeld[T any](held []Held[T], n int, kind string) (Held[T], error) {
	switch {
	case len(held) == 0:
		return Held[T]{}, fmt.Errorf("no %s held", kind)
	case n == 0 && len(held) == 1:
		return held[0], nil
	case n == 0:
		return Held[T]{}, fmt.Errorf("%d %ss held; select one by index", len(held), kind)
	case n < 1 || n > len(held):
		return Held[T]{}, fmt.Errorf("no %s at index %d", kind, n)
	default:
		return held[n-1], nil
	}
}

// firstCredentialIdentifier returns the first credential identifier
// authDetails names, or "" if none.
func firstCredentialIdentifier(authDetails []protocol.AuthorizationDetail) string {
	for _, detail := range authDetails {
		if len(detail.CredentialIdentifiers) > 0 {
			return detail.CredentialIdentifiers[0]
		}
	}
	return ""
}

// addIssuerToDir is AddIssuer against the wallet state in dir.
func addIssuerToDir(dir string, issuer *Issuer, makeDefault bool) error {
	if err := issuer.validate(); err != nil {
		return err
	}
	if issuer.IssuerURL == "" {
		return fmt.Errorf("issuer %q: an issuer URL is required", issuer.Alias)
	}

	state, err := LoadWalletStateFromDir(dir)
	if err != nil {
		return err
	}
	if _, ok := state.Issuers[issuer.Alias]; ok {
		return fmt.Errorf("issuer %q is already configured", issuer.Alias)
	}
	state.Issuers[issuer.Alias] = issuer

	// Make it the default, re-saving the previous default
	previous := state.DefaultIssuer
	if makeDefault || previous == "" {
		state.DefaultIssuer = issuer.Alias
		if previous != "" {
			if err := state.SaveWalletStateToDir(previous, dir); err != nil {
				return err
			}
		}
	}
	return state.SaveWalletStateToDir(issuer.Alias, dir)
}

// resolveIssuer looks up alias in state's configured issuers, falling back
// to state's default issuer when alias is empty.
func resolveIssuer(state *WalletState, alias string) (*Issuer, error) {
	if alias == "" {
		alias = state.DefaultIssuer
	}
	if alias == "" {
		return nil, fmt.Errorf("no issuer specified and no default issuer configured (see oid4vc issuer add)")
	}
	issuer, ok := state.Issuers[alias]
	if !ok {
		return nil, fmt.Errorf("no issuer %q configured (see oid4vc issuer add)", alias)
	}
	return issuer, nil
}

// SwitchIssuer makes alias the holder's new default issuer, persisting the
// change to both alias's file and, if it differs, the previous default
// issuer's file — each file's own Default flag is what LoadWalletState
// derives WalletState.DefaultIssuer from.
func SwitchIssuer(alias string) error {
	state, err := LoadWalletState()
	if err != nil {
		return err
	}

	if _, ok := state.Issuers[alias]; !ok {
		return fmt.Errorf("no issuer %q configured", alias)
	}

	previous := state.DefaultIssuer
	state.DefaultIssuer = alias

	if previous != "" && previous != alias {
		if err := state.SaveWalletState(previous); err != nil {
			return err
		}
	}
	return state.SaveWalletState(alias)
}
