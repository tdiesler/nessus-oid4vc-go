package vault

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/hashicorp/vault/api"
)

// PreAuthorizedCodeRole is the Vault token role MintPreAuthorizedCode
// creates tokens through.
const PreAuthorizedCodeRole = "preauth-code"

// AuthorizationAccessor ===============================================================================================

// AuthorizationAccessor accesses Vault's native userpass auth method.
type AuthorizationAccessor struct {
}

// NewAuthorizationAccessor constructs an AuthorizationAccessor.
func NewAuthorizationAccessor() *AuthorizationAccessor {
	return &AuthorizationAccessor{}
}

// Capabilities returns the capabilities token's policies grant on path
// (e.g. "create", "read") — evaluated by Vault's ACLs whether or not
// anything exists at path, so a path can name a permission rather than
// data.
func (s *AuthorizationAccessor) Capabilities(token *AccessToken, path string) ([]string, error) {
	client, err := NewClient(token.Token)
	if err != nil {
		return nil, err
	}

	capabilities, err := client.Sys().CapabilitiesSelf(path)
	if err != nil {
		return nil, fmt.Errorf("capabilities on %q: %w", path, err)
	}
	return capabilities, nil
}

// Login authenticates username/password against Vault's userpass auth method
// and returns the resulting AccessToken: a real Vault token, scoped by
// whatever policies are attached to username, usable directly against
// Vault's other APIs — e.g. EntityAccessor and KeyValueAccessor — with no
// OAuth/OIDC step involved.
func (s *AuthorizationAccessor) Login(username, password string) (*AccessToken, error) {
	client, err := NewClient()
	if err != nil {
		return nil, err
	}

	secret, err := client.Logical().Write("auth/userpass/login/"+username, map[string]any{
		"password": password,
	})
	if err != nil {
		return nil, fmt.Errorf("userpass login %q: %w", username, err)
	}
	if secret == nil || secret.Auth == nil {
		return nil, fmt.Errorf("userpass login %q: no auth in response", username)
	}

	token := NewAccessTokenFromAuth(secret.Auth)
	return token, nil
}

// MintPreAuthorizedCode creates a token through the PreAuthorizedCodeRole
// token role carrying policy, authenticated as token, and returns it
// response-wrapped for wrapTTL: the wrapping token — single-use, opaque,
// and expiring with wrapTTL — serves as an OID4VCI pre-authorized code,
// redeemed by UnwrapPreAuthorizedCode. Vault decides whether token may
// invoke the role, and the role which policies it may grant; token itself
// needs no access to what policy grants.
func (s *AuthorizationAccessor) MintPreAuthorizedCode(token *AccessToken, policy string, wrapTTL time.Duration) (string, error) {
	client, err := NewClient(token.Token)
	if err != nil {
		return "", err
	}
	client.SetWrappingLookupFunc(func(operation, path string) string {
		return wrapTTL.String()
	})

	secret, err := client.Logical().Write("auth/token/create/"+PreAuthorizedCodeRole, map[string]any{
		"policies":  []string{policy},
		"renewable": false,
	})
	if err != nil {
		return "", fmt.Errorf("mint pre-authorized code: %w", err)
	}
	if secret == nil || secret.WrapInfo == nil || secret.WrapInfo.Token == "" {
		return "", fmt.Errorf("mint pre-authorized code: no wrapping token in response")
	}
	return secret.WrapInfo.Token, nil
}

// RevokeToken revokes token at Vault's own token-revocation endpoint — the
// equivalent of a logout. A Vault token can always revoke itself, so this
// needs no privileges beyond token itself. The client must be
// authenticated as token before calling RevokeSelf: the Vault API only
// ever revokes whichever token the client itself is set to use, not an
// argument passed in.
func (s *AuthorizationAccessor) RevokeToken(token string) error {
	client, err := NewClient(token)
	if err != nil {
		return err
	}
	return client.Auth().Token().RevokeSelf(token)
}

// UnwrapPreAuthorizedCode redeems code, a pre-authorized code, for what it
// wraps — Vault allows this once: the token, for a code minted by
// MintPreAuthorizedCode, or the claims, for a code from
// WrapPreAuthorizedClaims. Exactly one of the two is returned.
func (s *AuthorizationAccessor) UnwrapPreAuthorizedCode(code string) (*AccessToken, map[string]any, error) {
	client, err := NewClient()
	if err != nil {
		return nil, nil, err
	}

	secret, err := client.Logical().Unwrap(code)
	if err != nil {
		return nil, nil, fmt.Errorf("unwrap pre-authorized code: %w", err)
	}
	switch {
	case secret != nil && secret.Auth != nil:
		return NewAccessTokenFromAuth(secret.Auth), nil, nil
	case secret != nil && secret.Data != nil:
		return nil, secret.Data, nil
	}
	return nil, nil, fmt.Errorf("unwrap pre-authorized code: neither auth nor data in response")
}

// WrapPreAuthorizedClaims response-wraps claims for wrapTTL at Vault's
// sys/wrapping/wrap, authenticated as token: the wrapping token — single
// use, opaque, and expiring with wrapTTL — serves as an OID4VCI
// pre-authorized code, redeemed by UnwrapPreAuthorizedCode. Vault's
// default policy lets any token wrap.
func (s *AuthorizationAccessor) WrapPreAuthorizedClaims(token *AccessToken, claims map[string]any, wrapTTL time.Duration) (string, error) {
	client, err := NewClient(token.Token)
	if err != nil {
		return "", err
	}
	client.SetWrappingLookupFunc(func(operation, path string) string {
		return wrapTTL.String()
	})

	secret, err := client.Logical().Write("sys/wrapping/wrap", claims)
	if err != nil {
		return "", fmt.Errorf("wrap pre-authorized claims: %w", err)
	}
	if secret == nil || secret.WrapInfo == nil || secret.WrapInfo.Token == "" {
		return "", fmt.Errorf("wrap pre-authorized claims: no wrapping token in response")
	}
	return secret.WrapInfo.Token, nil
}

// Functions -----------------------------------------------------------------------------------------------------------

// IsPermissionDenied reports whether err carries Vault's 403 Forbidden
// response — its ACLs denying the request.
func IsPermissionDenied(err error) bool {
	var respErr *api.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusForbidden
}

// OfferPermissionPath returns the Vault ACL path naming the permission to
// create a credential offer of credentialConfigurationId for targetUser:
// oid4vci/offers/<targetUser>/<credentialConfigurationId>. Nothing is
// stored there; a policy granting "create" on it grants the permission.
func OfferPermissionPath(targetUser, credentialConfigurationId string) string {
	return "oid4vci/offers/" + targetUser + "/" + credentialConfigurationId
}

func RevokeToken(token string) error {
	return NewAuthorizationAccessor().RevokeToken(token)
}

func UserpassLogin(username, password string) (*AccessToken, error) {
	return NewAuthorizationAccessor().Login(username, password)
}
