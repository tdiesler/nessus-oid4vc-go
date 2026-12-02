package protocol

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
)

// Grant types a TokenRequest redeems: the Authorization Code grant (RFC
// 6749 §4.1.3), refreshing an access token (RFC 6749 §6), and OID4VCI's
// Pre-Authorized Code Flow (OID4VCI §3.5, §4.1.1).
const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeRefreshToken      = "refresh_token"
	GrantTypePreAuthorizedCode = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
)

// NonceResponse =======================================================================================================

// NonceResponse is an OID4VCI Nonce Response (OID4VCI §7.2): a fresh
// c_nonce for the wallet's next key proof.
type NonceResponse struct {
	CNonce string `json:"c_nonce"`
}

// NewNonceResponse constructs a NonceResponse carrying cNonce.
func NewNonceResponse(cNonce string) NonceResponse {
	return NonceResponse{CNonce: cNonce}
}

// RevocationRequest ===================================================================================================

// RevocationRequest is an OAuth 2.0 Token Revocation Request (RFC 7009
// §2.1), identifying the client by client_id — a public client, with no
// secret.
type RevocationRequest struct {
	co.HttpPostRequest

	// Token is REQUIRED: the access or refresh token to revoke.
	Token string

	// TokenTypeHint is OPTIONAL: "access_token" or "refresh_token".
	TokenTypeHint string

	// ClientId identifies a public client (RFC 6749 §2.3.1); OPTIONAL here.
	ClientId string
}

// NewRevocationRequest constructs a RevocationRequest for token against
// endpoint, identifying the client as clientId.
func NewRevocationRequest(endpoint, clientId, token string) *RevocationRequest {
	req := &RevocationRequest{
		Token:    token,
		ClientId: clientId,
	}
	req.Endpoint = endpoint
	return req
}

// WithTokenTypeHint sets req's token_type_hint. Returns req.
func (req *RevocationRequest) WithTokenTypeHint(tokenTypeHint string) *RevocationRequest {
	req.TokenTypeHint = tokenTypeHint
	return req
}

// Send performs the revocation request; the authorization server answers
// with an empty 200 (RFC 7009 §2.2).
func (req *RevocationRequest) Send(httpClient *http.Client) error {
	_, err := req.PostBytes(httpClient, req.ToForm())
	return err
}

// ToForm renders req as its form body, omitting unset optional parameters.
func (req *RevocationRequest) ToForm() url.Values {
	form := url.Values{}
	form.Set("token", req.Token)
	setIfNotEmpty(form, "token_type_hint", req.TokenTypeHint)
	setIfNotEmpty(form, "client_id", req.ClientId)
	return form
}

// TokenRequest ========================================================================================================

// TokenRequest is an OAuth 2.0 Access Token Request (RFC 6749 §4.1.3, §6)
// or an OID4VCI Token Request (OID4VCI §6.1): a single token endpoint
// telling grants apart by grant_type, each grant using its own subset of
// the parameters. A confidential client authenticates with its credentials
// (RFC 6749 §2.3.1's "client_secret_basic" method); a public client only
// identifies itself by client_id, or — for an anonymous pre-authorized_code
// redemption (OID4VCI Appendix F.1) — not at all.
type TokenRequest struct {
	co.HttpPostRequest

	// GrantType is REQUIRED.
	GrantType string

	// Code and RedirectUri belong to the authorization_code grant.
	Code        string
	RedirectUri string

	// RefreshToken belongs to the refresh_token grant.
	RefreshToken string

	// PreAuthorizedCode and TxCode belong to the pre-authorized_code grant;
	// TxCode is OPTIONAL.
	PreAuthorizedCode string
	TxCode            string

	// ClientId identifies the client; ClientSecret, when set, authenticates
	// it via HTTP Basic auth instead of the form's client_id.
	ClientId     string
	ClientSecret string
}

// NewTokenRequest constructs a TokenRequest of grantType against endpoint
// as clientId, leaving the grant's own parameters to the caller. Prefer
// the grant-specific constructors.
func NewTokenRequest(endpoint, grantType, clientId string) *TokenRequest {
	req := &TokenRequest{
		GrantType: grantType,
		ClientId:  clientId,
	}
	req.Endpoint = endpoint
	return req
}

// NewAuthorizationCodeTokenRequest constructs a TokenRequest against
// endpoint redeeming code, issued for redirectUri, as clientId.
func NewAuthorizationCodeTokenRequest(endpoint, clientId, code, redirectUri string) *TokenRequest {
	req := NewTokenRequest(endpoint, GrantTypeAuthorizationCode, clientId)
	req.Code = code
	req.RedirectUri = redirectUri
	return req
}

// NewPreAuthorizedCodeTokenRequest constructs a TokenRequest against
// endpoint redeeming a credential offer's pre-authorized code as clientId
// — anonymously when clientId is empty.
func NewPreAuthorizedCodeTokenRequest(endpoint, clientId, preAuthorizedCode string) *TokenRequest {
	req := NewTokenRequest(endpoint, GrantTypePreAuthorizedCode, clientId)
	req.PreAuthorizedCode = preAuthorizedCode
	return req
}

// NewRefreshTokenRequest constructs a TokenRequest against endpoint
// redeeming refreshToken as clientId — anonymously when clientId is empty.
func NewRefreshTokenRequest(endpoint, clientId, refreshToken string) *TokenRequest {
	req := NewTokenRequest(endpoint, GrantTypeRefreshToken, clientId)
	req.RefreshToken = refreshToken
	return req
}

// WithClientSecret sets the secret req's client authenticates with.
// Returns req.
func (req *TokenRequest) WithClientSecret(clientSecret string) *TokenRequest {
	req.ClientSecret = clientSecret
	return req
}

// WithTxCode sets req's tx_code (OID4VCI §6.1). Returns req.
func (req *TokenRequest) WithTxCode(txCode string) *TokenRequest {
	req.TxCode = txCode
	return req
}

// Send performs the token request and returns the resulting tokens.
func (req *TokenRequest) Send(httpClient *http.Client) (*TokenResponse, error) {
	if req.ClientId != "" && req.ClientSecret != "" {
		req.WithBasicAuth(req.ClientId, req.ClientSecret)
	}

	token, err := req.Post[TokenResponse](httpClient, req.ToForm())
	if err != nil {
		return nil, err
	}
	return &token, nil
}

// ToForm renders req as its form body, omitting unset parameters. client_id
// is omitted too when ClientSecret is set, since Basic auth carries it then.
func (req *TokenRequest) ToForm() url.Values {
	form := url.Values{}
	form.Set("grant_type", req.GrantType)
	setIfNotEmpty(form, "code", req.Code)
	setIfNotEmpty(form, "redirect_uri", req.RedirectUri)
	setIfNotEmpty(form, "refresh_token", req.RefreshToken)
	setIfNotEmpty(form, "pre-authorized_code", req.PreAuthorizedCode)
	setIfNotEmpty(form, "tx_code", req.TxCode)
	if req.ClientSecret == "" {
		setIfNotEmpty(form, "client_id", req.ClientId)
	}
	return form
}

// TokenResponse =======================================================================================================

// TokenResponse is an OAuth 2.0 Access Token Response (RFC 6749 §4.1.4,
// §5.1), carrying an OpenID Connect id_token (OIDC Core §3.1.3.3) when the
// openid scope was requested, and the authorization_details naming the
// credential(s) the access token is entitled to (RFC 9396 §7, OID4VCI
// §6.2).
type TokenResponse struct {
	AccessToken          string                `json:"access_token"`
	TokenType            string                `json:"token_type"`
	IdToken              string                `json:"id_token,omitempty"`
	RefreshToken         string                `json:"refresh_token,omitempty"`
	ExpiresIn            int                   `json:"expires_in"`
	AuthorizationDetails []AuthorizationDetail `json:"authorization_details,omitempty"`
}

// NewTokenResponse constructs a Bearer TokenResponse valid for ttl.
func NewTokenResponse(accessToken, refreshToken, idToken string, ttl time.Duration, authorizationDetails []AuthorizationDetail) *TokenResponse {
	return &TokenResponse{
		AccessToken:          accessToken,
		TokenType:            "Bearer",
		IdToken:              idToken,
		RefreshToken:         refreshToken,
		ExpiresIn:            int(ttl.Seconds()),
		AuthorizationDetails: authorizationDetails,
	}
}

// Functions -----------------------------------------------------------------------------------------------------------

// ParseRevocationRequest parses a revocation request's form body. The
// result has no Endpoint: that's where the request was received, not part
// of it.
func ParseRevocationRequest(form url.Values) *RevocationRequest {
	return NewRevocationRequest("", form.Get("client_id"), form.Get("token")).
		WithTokenTypeHint(form.Get("token_type_hint"))
}

// ParseTokenRequest parses a token request's form body, failing on a
// missing grant_type. The result has no Endpoint, and no ClientSecret:
// Basic auth credentials travel in a header, not the form.
func ParseTokenRequest(form url.Values) (*TokenRequest, error) {
	grantType := form.Get("grant_type")
	if grantType == "" {
		return nil, fmt.Errorf("missing grant_type")
	}

	req := NewTokenRequest("", grantType, form.Get("client_id")).
		WithTxCode(form.Get("tx_code"))
	req.Code = form.Get("code")
	req.RedirectUri = form.Get("redirect_uri")
	req.RefreshToken = form.Get("refresh_token")
	req.PreAuthorizedCode = form.Get("pre-authorized_code")
	return req, nil
}

// setIfNotEmpty sets key to value in values, unless value is empty.
func setIfNotEmpty(values url.Values, key, value string) {
	if value != "" {
		values.Set(key, value)
	}
}
