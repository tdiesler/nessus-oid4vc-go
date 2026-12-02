package holder

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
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

// revokeToken revokes token at revocationEndpoint (RFC 7009), identifying
// itself as clientId — a public client, so no client secret.
func revokeToken(revocationEndpoint, clientId, token string) error {
	if err := protocol.NewRevocationRequest(revocationEndpoint, clientId, token).Send(http.DefaultClient); err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	return nil
}

// verifyIdToken validates idToken per OIDC Core §3.1.3.7 — its signature
// against metadata's JWKS, its iss against metadata's issuer, its aud
// against clientId, and its expiry, which it must carry — and returns its
// claims.
func verifyIdToken(metadata *protocol.AuthorizationServerMetadata, clientId, idToken string) (*protocol.IdTokenClaims, error) {
	if idToken == "" {
		return nil, fmt.Errorf("token response carries no id_token")
	}

	jwks, err := co.FetchJWKS(http.DefaultClient, metadata.JwksUri)
	if err != nil {
		return nil, err
	}
	var claims protocol.IdTokenClaims
	if err := co.VerifyJWT(idToken, jwks, &claims); err != nil {
		return nil, fmt.Errorf("id_token: %w", err)
	}

	// Validate iss, aud, and exp
	if claims.Expiry == nil {
		return nil, fmt.Errorf("id_token: no exp")
	}
	expected := jwt.Expected{Issuer: metadata.Issuer, AnyAudience: jwt.Audience{clientId}, Time: time.Now()}
	if err := claims.Validate(expected); err != nil {
		return nil, fmt.Errorf("id_token: %w", err)
	}
	return &claims, nil
}
