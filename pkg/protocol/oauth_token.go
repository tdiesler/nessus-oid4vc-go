package protocol

import (
	"net/http"
	"net/url"
	"time"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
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

// TokenRequest ========================================================================================================

// TokenRequest is an OAuth 2.0 Access Token Request for the Authorization
// Code grant (RFC 6749 §4.1.3), authenticated with the client's credentials
// (RFC 6749 §2.3.1's "client_secret_basic" method).
type TokenRequest struct {
	co.HttpPostRequest
	Code         string
	ClientId     string
	ClientSecret string
	GrantType    string
	RedirectUri  string
}

// NewTokenRequest constructs a TokenRequest for the Authorization Code
// grant against endpoint, authenticating as clientId/clientSecret.
func NewTokenRequest(endpoint, code, redirectUri, clientId, clientSecret string) *TokenRequest {
	return &TokenRequest{
		Endpoint:     endpoint,
		GrantType:    "authorization_code",
		Code:         code,
		RedirectUri:  redirectUri,
		ClientId:     clientId,
		ClientSecret: clientSecret,
	}
}

// Send performs the Access Token Request and returns the resulting tokens.
func (r *TokenRequest) Send(httpClient *http.Client) (*TokenResponse, error) {

	// Build the Access Token Request's form body.
	form := url.Values{}
	form.Set("grant_type", r.GrantType)
	form.Set("code", r.Code)
	form.Set("redirect_uri", r.RedirectUri)

	// Authenticate as the client, when credentials are available.
	if r.ClientId != "" && r.ClientSecret != "" {
		r.WithBasicAuth(r.ClientId, r.ClientSecret)
	}

	// Redeem the code.
	token, err := r.Post[TokenResponse](httpClient, form)
	if err != nil {
		return nil, err
	}

	return &token, nil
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
