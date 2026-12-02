package oauth

import (
	"fmt"
	"net/http"

	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

// OAuth TokenAccessor =================================================================================================

// TokenAccessor accesses an authorization server's token endpoint,
// e.g. to redeem an authorization code for tokens.
type TokenAccessor struct {
	httpClient *http.Client
}

// NewTokenAccessor constructs an TokenAccessor, reusing
// Vault's own configured (TLS-aware) HTTP client rather than http.DefaultClient
// — the token endpoint lives on the same server, it just doesn't speak
// Vault's request/response envelope (no X-Vault-Token, no JSON body), so we
// still build the request by hand instead of going through Logical().
func NewTokenAccessor() (*TokenAccessor, error) {
	client, err := vault.NewClient()
	if err != nil {
		return nil, err
	}
	return &TokenAccessor{httpClient: client.CloneConfig().HttpClient}, nil
}

// ExchangeAuthorizationCode redeems code for tokens at the named OIDC
// client's discovered authorization server token endpoint.
func (a *TokenAccessor) ExchangeAuthorizationCode(clientName, code, redirectUri string) (*protocol.TokenResponse, error) {

	// Discover the token endpoint.
	discovery, err := NewWellKnownAccessor()
	if err != nil {
		return nil, err
	}
	metadata, err := discovery.AuthorizationServerMetadata()
	if err != nil {
		return nil, fmt.Errorf("discover authorization server metadata: %w", err)
	}

	// Resolve the client's credentials.
	clientId, err := vault.DiscoverClientId(clientName)
	if err != nil {
		return nil, err
	}
	clientSecret, err := vault.DiscoverClientSecret(clientName)
	if err != nil {
		return nil, err
	}

	// Redeem the code.
	req := protocol.NewAuthorizationCodeTokenRequest(metadata.TokenEndpoint, clientId, code, redirectUri).
		WithClientSecret(clientSecret)
	return req.Send(a.httpClient)
}
