package oid4vci

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/go-jose/go-jose/v4"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// OAuthClient ===============================================================================================================

// OAuthClient drives an OAuth 2.0 Authorization Code flow against a
// CredentialIssuer from the client's side — the role a holder plays
// against this service, as a public client (RFC 6749 §2.1), with no
// secret. Unlike Client (this server's registration record for a caller),
// OAuthClient is the caller itself; it has no dependency on testing and is
// just as usable from a real holder simulator or CLI as from a test.
type OAuthClient struct {
	baseUrl     string
	clientId    string
	redirectUri string
	scope       string
	issuerState string
	httpClient  *http.Client
}

// NewOAuthClient constructs an OAuthClient for the authorization server at
// baseURL, identifying itself as clientId.
func NewOAuthClient() (*OAuthClient, error) {

	cfg, err := co.GetAppConfig()
	if err != nil {
		return nil, err
	}

	baseUrl := cfg.Oid4vciAddr
	redirectUri := cfg.RedirectUri

	client := OAuthClient{
		baseUrl:     baseUrl,
		clientId:    cfg.OidcClient,
		redirectUri: redirectUri,
		httpClient: &http.Client{
			// /authorize responds with a redirect carrying the authorization
			// code in its query string — the thing Authorize needs to read,
			// not follow.
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	return &client, nil
}

// WithClientId sets the client_id c identifies itself with; empty makes
// ExchangePreAuthorizedCode anonymous. Returns c.
func (c *OAuthClient) WithClientId(clientId string) *OAuthClient {
	c.clientId = clientId
	return c
}

// WithIssuerState sets the issuer_state (OID4VCI §5.1.3) c.Authorize
// passes, binding the authorization to the credential offer carrying it.
func (c *OAuthClient) WithIssuerState(issuerState string) *OAuthClient {
	c.issuerState = issuerState
	return c
}

// WithScope sets the scope c.Authorize requests.
func (c *OAuthClient) WithScope(scope string) *OAuthClient {
	c.scope = scope
	return c
}

// Authorize submits username/password to /authorize, the way a holder's
// user-agent submitting a rendered login form would, and returns the
// resulting authorization code from the redirect callback.
func (c *OAuthClient) Authorize(username, password string) (string, error) {
	authRequest := protocol.NewAuthorizationRequest(c.baseUrl+"/authorize", c.clientId).
		WithRedirectUri(c.redirectUri).
		WithScope(c.scope).
		WithIssuerState(c.issuerState)
	form := authRequest.ToValues()
	form.Set("username", username)
	form.Set("password", password)
	resp, err := c.httpClient.PostForm(authRequest.Endpoint, form)
	if err != nil {
		return "", fmt.Errorf("authorize: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("authorize: %s: %s", resp.Status, body)
	}

	callback, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		return "", fmt.Errorf("authorize: parse callback redirect: %w", err)
	}
	authResponse := protocol.ParseAuthorizationResponse(callback.Query())
	if err := authResponse.Err(); err != nil {
		return "", fmt.Errorf("authorize: %w", err)
	}
	if authResponse.Code == "" {
		return "", fmt.Errorf("authorize: no code in callback redirect")
	}
	return authResponse.Code, nil
}

// CreateCredentialOffer asks the issuer's create-credential-offer endpoint,
// authenticated with accessToken, for an offer of credentialConfigurationId
// for targetUser: a pre-authorized_code grant offer with preAuth —
// requiring a transaction code with txCode — or an authorization_code
// grant offer otherwise.
func (c *OAuthClient) CreateCredentialOffer(accessToken, credentialConfigurationId, targetUser string, preAuth, txCode bool) (*protocol.CredentialOfferURI, error) {
	offerRequest := protocol.NewCreateCredentialOfferRequest(credentialConfigurationId, targetUser).
		WithPreAuthorized(preAuth).
		WithTxCode(txCode)
	req := co.NewHttpGetRequest(c.baseUrl + "/protocol/oid4vc/create-credential-offer")
	req.Params = offerRequest.ToValues()
	req.WithBearerAuth(accessToken)

	offer, err := req.Fetch[protocol.CredentialOfferURI](c.httpClient)
	if err != nil {
		return nil, fmt.Errorf("create credential offer: %w", err)
	}
	return &offer, nil
}

// CreateCredentialOfferWithVaultToken is CreateCredentialOffer
// authenticated natively with vaultToken instead of an access token.
func (c *OAuthClient) CreateCredentialOfferWithVaultToken(vaultToken, credentialConfigurationId, targetUser string, preAuth, txCode bool) (*protocol.CredentialOfferURI, error) {
	offerRequest := protocol.NewCreateCredentialOfferRequest(credentialConfigurationId, targetUser).
		WithPreAuthorized(preAuth).
		WithTxCode(txCode)
	req := co.NewHttpGetRequest(c.baseUrl + "/protocol/oid4vc/create-credential-offer")
	req.Params = offerRequest.ToValues()
	req.WithVaultToken(vaultToken)

	offer, err := req.Fetch[protocol.CredentialOfferURI](c.httpClient)
	if err != nil {
		return nil, fmt.Errorf("create credential offer: %w", err)
	}
	return &offer, nil
}

// ExchangeCode redeems code at /token, identifying itself as c.clientId.
func (c *OAuthClient) ExchangeCode(code string) (*protocol.TokenResponse, error) {
	token, err := protocol.NewAuthorizationCodeTokenRequest(c.baseUrl+"/token", c.clientId, code, c.redirectUri).Send(c.httpClient)
	if err != nil {
		return nil, fmt.Errorf("exchange code: %w", err)
	}
	return token, nil
}

// ExchangePreAuthorizedCode redeems a credential offer's pre-authorized
// code at /token (OID4VCI §6.1), with txCode when non-empty, identifying
// itself as c.clientId — or anonymously, without client_id, when that's
// empty.
func (c *OAuthClient) ExchangePreAuthorizedCode(code, txCode string) (*protocol.TokenResponse, error) {
	token, err := protocol.NewPreAuthorizedCodeTokenRequest(c.baseUrl+"/token", c.clientId, code).
		WithTxCode(txCode).
		Send(c.httpClient)
	if err != nil {
		return nil, fmt.Errorf("exchange pre-authorized code: %w", err)
	}
	return token, nil
}

// FetchCredential requests a credential from /credential, naming it by
// credentialIdentifier (from authorization_details), proving possession of
// a holder key via proofJwt, and authenticating with accessToken. Returns
// the issued credential string.
func (c *OAuthClient) FetchCredential(accessToken, credentialIdentifier, proofJwt string) (string, error) {
	reqBody := protocol.NewCredentialRequest(credentialIdentifier, proofJwt)
	data, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("fetch credential: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, c.baseUrl+"/credential", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch credential: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("fetch credential: read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch credential: %s: %s", resp.Status, body)
	}

	var cred protocol.CredentialResponse
	if err := json.Unmarshal(body, &cred); err != nil {
		return "", fmt.Errorf("fetch credential: decode response: %w", err)
	}
	if len(cred.Credentials) == 0 {
		return "", fmt.Errorf("fetch credential: no credentials in response")
	}
	return cred.Credentials[0].Credential, nil
}

// FetchCredentialIssuerMetadata fetches the authorization server's OID4VCI
// credential issuer metadata document.
func (c *OAuthClient) FetchCredentialIssuerMetadata() (*protocol.CredentialIssuerMetadata, error) {
	req := co.NewHttpGetRequest(c.baseUrl + "/.well-known/openid-credential-issuer")
	metadata, err := req.Fetch[protocol.CredentialIssuerMetadata](c.httpClient)
	if err != nil {
		return nil, fmt.Errorf("fetch credential issuer metadata: %w", err)
	}
	return &metadata, nil
}

// FetchCredentialOffer fetches the Credential Offer whose
// credential_offer_uri (OID4VCI §4.1.3) ends in nonce, from the
// authorization server's /credential-offer endpoint.
func (c *OAuthClient) FetchCredentialOffer(nonce string) (*protocol.CredentialOffer, error) {
	req := co.NewHttpGetRequest(c.baseUrl + "/credential-offer/" + nonce)
	offer, err := req.Fetch[protocol.CredentialOffer](c.httpClient)
	if err != nil {
		return nil, fmt.Errorf("fetch credential offer: %w", err)
	}
	return &offer, nil
}

// FetchJWKS fetches the authorization server's JWKS document.
func (c *OAuthClient) FetchJWKS() (*jose.JSONWebKeySet, error) {
	return co.FetchJWKS(c.httpClient, c.baseUrl+"/jwks.json")
}

// FetchNonce fetches a fresh c_nonce from /nonce, required to bind the next
// key-proof JWT to the credential request it accompanies.
func (c *OAuthClient) FetchNonce() (string, error) {
	resp, err := c.httpClient.Post(c.baseUrl+"/nonce", "application/json", nil)
	if err != nil {
		return "", fmt.Errorf("fetch nonce: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("fetch nonce: %s: %s", resp.Status, body)
	}

	var nonce protocol.NonceResponse
	if err := json.NewDecoder(resp.Body).Decode(&nonce); err != nil {
		return "", fmt.Errorf("fetch nonce: decode response: %w", err)
	}
	return nonce.CNonce, nil
}

// RefreshToken redeems refreshToken at /token for a new TokenResponse,
// identifying itself as c.clientId.
func (c *OAuthClient) RefreshToken(refreshToken string) (*protocol.TokenResponse, error) {
	token, err := protocol.NewRefreshTokenRequest(c.baseUrl+"/token", c.clientId, refreshToken).Send(c.httpClient)
	if err != nil {
		return nil, fmt.Errorf("refresh token: %w", err)
	}
	return token, nil
}

// UserInfo fetches claims for accessToken from /userinfo.
func (c *OAuthClient) UserInfo(accessToken string) (map[string]any, error) {
	req, err := http.NewRequest(http.MethodGet, c.baseUrl+"/userinfo", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("userinfo: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("userinfo: %s: %s", resp.Status, body)
	}

	var claims map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&claims); err != nil {
		return nil, fmt.Errorf("userinfo: decode response: %w", err)
	}
	return claims, nil
}
