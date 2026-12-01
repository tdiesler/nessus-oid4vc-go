package oauth

import (
	"fmt"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

// AuthorizationAccessor ===============================================================================================

// AuthorizationAccessor accesses Vault's OAuth endpoint.
type AuthorizationAccessor struct {
}

// NewAuthorizationAccessor constructs an AuthorizationAccessor
func NewAuthorizationAccessor() (*AuthorizationAccessor, error) {
	return &AuthorizationAccessor{}, nil
}

// CodeFlowAuthorization drives an OAuth 2.0 Authorization Code flow against
// Vault's own OIDC provider, the way a holder would, and returns the
// resulting authorization code. The interactive login itself is delegated
// to a BrowserAuthorizer.
func (s *AuthorizationAccessor) CodeFlowAuthorization(client, scope, username, password string) (string, error) {
	cfg, err := co.GetAppConfig()
	if err != nil {
		return "", err
	}

	// Discover the authorization endpoint.
	discovery, err := NewWellKnownAccessor()
	if err != nil {
		return "", err
	}
	metadata, err := discovery.AuthorizationServerMetadata()
	if err != nil {
		return "", fmt.Errorf("discover authorization server metadata: %w", err)
	}

	// Resolve the client's id.
	clientId, err := vault.DiscoverClientId(client)
	if err != nil {
		return "", err
	}

	// Build the Authorization Request.
	authReq := protocol.NewAuthorizationRequest(metadata.AuthorizationEndpoint, clientId).
		WithRedirectUri(cfg.RedirectUri).
		WithScope(scope)

	// Complete it interactively, as a holder's user-agent would.
	authorizer, err := NewChromeAuthorizer()
	if err != nil {
		return "", err
	}
	return authorizer.Authorize(authReq, username, password)
}
