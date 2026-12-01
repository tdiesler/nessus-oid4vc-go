package holder

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// TokenEndpointAccessor =================================================================================================

// TokenEndpointAccessor redeems grants at an issuer's token endpoint, as
// that issuer's type requires — every operation identifying the holder as
// a public client (no client secret). Each returns the issued Token and
// the authorization_details (RFC 9396) the token response carries, naming
// the credential(s) the token is entitled to.
type TokenEndpointAccessor interface {

	// ExchangeAuthorizationCode redeems code, issued for redirectUri, as
	// clientId (RFC 6749 §4.1.3), also returning the token response's
	// id_token (OIDC Core §3.1.3.3), if any.
	ExchangeAuthorizationCode(tokenEndpoint, clientId, code, redirectUri string) (*Token, []protocol.AuthorizationDetail, string, error)

	// ExchangePreAuthorizedCode redeems a credential offer's
	// pre-authorized code, with txCode when non-empty (OID4VCI §6.1),
	// identifying itself as clientId where the issuer requires a client.
	ExchangePreAuthorizedCode(tokenEndpoint, clientId, code, txCode string) (*Token, []protocol.AuthorizationDetail, error)

	// RefreshToken redeems token's refresh token (RFC 6749 §6) — as
	// clientId, or anonymously for an Anonymous token. The issuer may
	// rotate the refresh token, so callers must replace their stored Token
	// with the one returned, not just its access token.
	RefreshToken(tokenEndpoint, clientId string, token *Token) (*Token, []protocol.AuthorizationDetail, error)
}

// KeycloakTokenEndpointAccessor =========================================================================================

// KeycloakTokenEndpointAccessor accesses a Keycloak realm's token
// endpoint, which authenticates the client for every grant — including
// pre-authorized_code, for which it supports no anonymous access.
type KeycloakTokenEndpointAccessor struct {
	tokenEndpointAccessor
}

// NewKeycloakTokenEndpointAccessor constructs a
// KeycloakTokenEndpointAccessor.
func NewKeycloakTokenEndpointAccessor() KeycloakTokenEndpointAccessor {
	return KeycloakTokenEndpointAccessor{}
}

// ExchangePreAuthorizedCode redeems code as clientId.
func (a KeycloakTokenEndpointAccessor) ExchangePreAuthorizedCode(tokenEndpoint, clientId, code, txCode string) (*Token, []protocol.AuthorizationDetail, error) {
	return a.exchangePreAuthorizedCode(tokenEndpoint, clientId, code, txCode)
}

// VaultTokenEndpointAccessor ============================================================================================

// VaultTokenEndpointAccessor accesses the vault issuer's token endpoint,
// which supports anonymous access for the pre-authorized_code grant.
type VaultTokenEndpointAccessor struct {
	tokenEndpointAccessor
}

// NewVaultTokenEndpointAccessor constructs a VaultTokenEndpointAccessor.
func NewVaultTokenEndpointAccessor() VaultTokenEndpointAccessor {
	return VaultTokenEndpointAccessor{}
}

// ExchangePreAuthorizedCode redeems code anonymously, without client_id,
// so the resulting Token is Anonymous.
func (a VaultTokenEndpointAccessor) ExchangePreAuthorizedCode(tokenEndpoint, _, code, txCode string) (*Token, []protocol.AuthorizationDetail, error) {
	return a.exchangePreAuthorizedCode(tokenEndpoint, "", code, txCode)
}

// tokenEndpointAccessor =================================================================================================

// tokenEndpointAccessor holds the token endpoint operations every issuer
// type performs alike, embedded by each TokenEndpointAccessor.
type tokenEndpointAccessor struct{}

// ExchangeAuthorizationCode redeems code, issued for redirectUri, as
// clientId.
func (a tokenEndpointAccessor) ExchangeAuthorizationCode(tokenEndpoint, clientId, code, redirectUri string) (*Token, []protocol.AuthorizationDetail, string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", clientId)
	form.Set("code", code)
	form.Set("redirect_uri", redirectUri)

	body, err := a.post(tokenEndpoint, form)
	if err != nil {
		return nil, nil, "", fmt.Errorf("exchange authorization code: %w", err)
	}
	return a.token(body, false), body.AuthorizationDetails, body.IdToken, nil
}

// RefreshToken redeems token's refresh token as clientId, or without
// client_id for an Anonymous token, keeping the token's anonymity.
func (a tokenEndpointAccessor) RefreshToken(tokenEndpoint, clientId string, token *Token) (*Token, []protocol.AuthorizationDetail, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", token.RefreshToken)
	if !token.Anonymous {
		form.Set("client_id", clientId)
	}

	body, err := a.post(tokenEndpoint, form)
	if err != nil {
		return nil, nil, fmt.Errorf("refresh token: %w", err)
	}
	return a.token(body, token.Anonymous), body.AuthorizationDetails, nil
}

// Private -------------------------------------------------------------------------------------------------------------

// exchangePreAuthorizedCode redeems code with txCode, when non-empty, as
// clientId — or anonymously, yielding an Anonymous Token, when clientId is
// empty.
func (a tokenEndpointAccessor) exchangePreAuthorizedCode(tokenEndpoint, clientId, code, txCode string) (*Token, []protocol.AuthorizationDetail, error) {
	form := url.Values{}
	form.Set("grant_type", protocol.GrantTypePreAuthorizedCode)
	form.Set("pre-authorized_code", code)
	if txCode != "" {
		form.Set("tx_code", txCode)
	}
	if clientId != "" {
		form.Set("client_id", clientId)
	}

	body, err := a.post(tokenEndpoint, form)
	if err != nil {
		return nil, nil, fmt.Errorf("exchange pre-authorized code: %w", err)
	}
	return a.token(body, clientId == ""), body.AuthorizationDetails, nil
}

// post sends form to tokenEndpoint and decodes the token response.
func (a tokenEndpointAccessor) post(tokenEndpoint string, form url.Values) (protocol.TokenResponse, error) {
	req := co.HttpPostRequest{Endpoint: tokenEndpoint}
	return req.Post[protocol.TokenResponse](http.DefaultClient, form)
}

// token builds the Token body carries, anonymous as given.
func (a tokenEndpointAccessor) token(body protocol.TokenResponse, anonymous bool) *Token {
	token := NewToken(body.AccessToken, body.RefreshToken, time.Now().Add(time.Duration(body.ExpiresIn)*time.Second))
	token.Anonymous = anonymous
	return token
}

// Functions -----------------------------------------------------------------------------------------------------------

// newTokenEndpointAccessor returns the TokenEndpointAccessor for an issuer
// of issuerType (IssuerKeycloak or IssuerVault).
func newTokenEndpointAccessor(issuerType string) (TokenEndpointAccessor, error) {
	switch issuerType {
	case IssuerKeycloak:
		return NewKeycloakTokenEndpointAccessor(), nil
	case IssuerVault:
		return NewVaultTokenEndpointAccessor(), nil
	default:
		return nil, fmt.Errorf("unknown issuer type %q", issuerType)
	}
}
