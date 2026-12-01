package holder

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// Functions ---------------------------------------------------------------------------------------------------------

// discoverCredentialIssuerMetadata fetches issuerURL's OID4VCI credential
// issuer metadata document.
func discoverCredentialIssuerMetadata(issuerURL string) (*protocol.CredentialIssuerMetadata, error) {
	req := co.NewHttpGetRequest(issuerURL + "/.well-known/openid-credential-issuer")
	metadata, err := req.Fetch[protocol.CredentialIssuerMetadata](http.DefaultClient)
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", issuerURL, err)
	}
	return &metadata, nil
}

// discoverMetadata fetches issuerURL's OpenID Connect discovery document.
func discoverMetadata(issuerURL string) (*protocol.AuthorizationServerMetadata, error) {
	req := co.NewHttpGetRequest(issuerURL + "/.well-known/openid-configuration")
	metadata, err := req.Fetch[protocol.AuthorizationServerMetadata](http.DefaultClient)
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", issuerURL, err)
	}
	return &metadata, nil
}

// EndSession revokes token's session at endSessionEndpoint (Keycloak's
// logout endpoint), authenticating as clientId. Keycloak answers with 204
// No Content, so this doesn't go through co.HttpPostRequest.Post, which
// always expects a JSON body.
func endSession(endSessionEndpoint, clientId string, token *Token) error {
	form := url.Values{}
	form.Set("client_id", clientId)
	form.Set("refresh_token", token.RefreshToken)

	resp, err := http.PostForm(endSessionEndpoint, form)
	if err != nil {
		return fmt.Errorf("end session: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("end session: %s: %s", resp.Status, body)
	}
	return nil
}

// exchangeAuthorizationCode redeems code for tokens at tokenEndpoint,
// authenticating as clientId — a public client, so no client secret. It
// also returns any authorization_details the token response carries
// (RFC 9396), naming the credential(s) this session is now entitled to,
// and its id_token (OIDC Core §3.1.3.3), if any.
func exchangeAuthorizationCode(tokenEndpoint, clientId, code, redirectUri string) (*Token, []protocol.AuthorizationDetail, string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", clientId)
	form.Set("code", code)
	form.Set("redirect_uri", redirectUri)

	req := co.HttpPostRequest{Endpoint: tokenEndpoint}
	body, err := req.Post[protocol.TokenResponse](http.DefaultClient, form)
	if err != nil {
		return nil, nil, "", fmt.Errorf("exchange authorization code: %w", err)
	}
	token := NewToken(body.AccessToken, body.RefreshToken, time.Now().Add(time.Duration(body.ExpiresIn)*time.Second))
	return token, body.AuthorizationDetails, body.IdToken, nil
}

// exchangePreAuthorizedCode redeems preAuthorizedCode — with txCode when
// non-empty — for an access token at tokenEndpoint (OID4VCI §6.1),
// identifying itself as clientId — a public client, so no client secret.
// It also returns the authorization_details the token response carries,
// naming the credential(s) the token is entitled to.
func exchangePreAuthorizedCode(tokenEndpoint, clientId, preAuthorizedCode, txCode string) (*Token, []protocol.AuthorizationDetail, error) {
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code")
	form.Set("client_id", clientId)
	form.Set("pre-authorized_code", preAuthorizedCode)
	if txCode != "" {
		form.Set("tx_code", txCode)
	}

	req := co.HttpPostRequest{Endpoint: tokenEndpoint}
	body, err := req.Post[protocol.TokenResponse](http.DefaultClient, form)
	if err != nil {
		return nil, nil, fmt.Errorf("exchange pre-authorized code: %w", err)
	}
	token := NewToken(body.AccessToken, body.RefreshToken, time.Now().Add(time.Duration(body.ExpiresIn)*time.Second))
	return token, body.AuthorizationDetails, nil
}

// refreshToken redeems token's refresh token for a new Token at
// tokenEndpoint, authenticating as clientId — a public client, so no
// client secret. Keycloak issues a new refresh token alongside the new
// access token (RFC 6749 §6), so callers must replace their stored Token
// with the one returned here, not just its access token.
func refreshToken(tokenEndpoint, clientId string, token *Token) (*Token, []protocol.AuthorizationDetail, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", clientId)
	form.Set("refresh_token", token.RefreshToken)

	req := co.HttpPostRequest{Endpoint: tokenEndpoint}
	body, err := req.Post[protocol.TokenResponse](http.DefaultClient, form)
	if err != nil {
		return nil, nil, fmt.Errorf("refresh token: %w", err)
	}
	refreshed := NewToken(body.AccessToken, body.RefreshToken, time.Now().Add(time.Duration(body.ExpiresIn)*time.Second))
	return refreshed, body.AuthorizationDetails, nil
}

// revokeToken revokes token at revocationEndpoint (RFC 7009), identifying
// itself as clientId — a public client, so no client secret.
func revokeToken(revocationEndpoint, clientId, token string) error {
	form := url.Values{}
	form.Set("token", token)
	form.Set("client_id", clientId)

	resp, err := http.PostForm(revocationEndpoint, form)
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("revoke token: %s: %s", resp.Status, body)
	}
	return nil
}

// verifyIdToken validates idToken per OIDC Core §3.1.3.7 — its signature
// against metadata's JWKS, its iss against metadata's issuer, its aud
// against clientId, and its expiry — and returns its claims.
func verifyIdToken(metadata *protocol.AuthorizationServerMetadata, clientId, idToken string) (map[string]any, error) {
	if idToken == "" {
		return nil, fmt.Errorf("token response carries no id_token")
	}

	jwks, err := co.FetchJWKS(http.DefaultClient, metadata.JwksUri)
	if err != nil {
		return nil, err
	}
	claims, err := co.VerifyJWT(idToken, jwks)
	if err != nil {
		return nil, fmt.Errorf("id_token: %w", err)
	}

	// Validate iss, aud, and exp
	if iss, _ := claims["iss"].(string); iss != metadata.Issuer {
		return nil, fmt.Errorf("id_token: iss %q is not issuer %q", iss, metadata.Issuer)
	}
	var audience []string
	switch aud := claims["aud"].(type) {
	case string:
		audience = []string{aud}
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok {
				audience = append(audience, s)
			}
		}
	}
	if !slices.Contains(audience, clientId) {
		return nil, fmt.Errorf("id_token: aud %v does not include client %q", audience, clientId)
	}
	exp, _ := claims["exp"].(float64)
	if time.Now().After(time.Unix(int64(exp), 0)) {
		return nil, fmt.Errorf("id_token: expired")
	}
	return claims, nil
}
