package protocol

// AuthorizationServerMetadata =========================================================================================

// AuthorizationServerMetadata is the subset of an OAuth 2.0 Authorization
// Server Metadata (RFC 8414 §2) / OpenID Connect Discovery (OIDC Discovery
// §3) document this project builds and consumes, served at
// /.well-known/openid-configuration.
type AuthorizationServerMetadata struct {
	Issuer                 string   `json:"issuer"`
	AuthorizationEndpoint  string   `json:"authorization_endpoint"`
	TokenEndpoint          string   `json:"token_endpoint"`
	UserinfoEndpoint       string   `json:"userinfo_endpoint,omitempty"`
	EndSessionEndpoint     string   `json:"end_session_endpoint,omitempty"`
	RevocationEndpoint     string   `json:"revocation_endpoint,omitempty"`
	JwksUri                string   `json:"jwks_uri"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	ResponseTypesSupported []string `json:"response_types_supported,omitempty"`
	GrantTypesSupported    []string `json:"grant_types_supported,omitempty"`

	// PreAuthorizedGrantAnonymousAccessSupported reports whether the token
	// endpoint accepts a pre-authorized_code Token Request without
	// client_id (OID4VCI §12.3).
	PreAuthorizedGrantAnonymousAccessSupported bool `json:"pre-authorized_grant_anonymous_access_supported,omitempty"`
}

// NewAuthorizationServerMetadata constructs an AuthorizationServerMetadata
// for issuer with its required endpoints and JWKS location.
func NewAuthorizationServerMetadata(issuer, authorizationEndpoint, tokenEndpoint, jwksUri string) *AuthorizationServerMetadata {
	return &AuthorizationServerMetadata{
		Issuer:                issuer,
		AuthorizationEndpoint: authorizationEndpoint,
		TokenEndpoint:         tokenEndpoint,
		JwksUri:               jwksUri,
	}
}

// WithGrantTypesSupported sets m's grant_types_supported. Returns m.
func (m *AuthorizationServerMetadata) WithGrantTypesSupported(grantTypes ...string) *AuthorizationServerMetadata {
	m.GrantTypesSupported = grantTypes
	return m
}

// WithPreAuthorizedGrantAnonymousAccessSupported sets m's
// pre-authorized_grant_anonymous_access_supported. Returns m.
func (m *AuthorizationServerMetadata) WithPreAuthorizedGrantAnonymousAccessSupported(supported bool) *AuthorizationServerMetadata {
	m.PreAuthorizedGrantAnonymousAccessSupported = supported
	return m
}

// WithResponseTypesSupported sets m's response_types_supported. Returns m.
func (m *AuthorizationServerMetadata) WithResponseTypesSupported(responseTypes ...string) *AuthorizationServerMetadata {
	m.ResponseTypesSupported = responseTypes
	return m
}

// WithRevocationEndpoint sets m's revocation_endpoint (RFC 7009). Returns m.
func (m *AuthorizationServerMetadata) WithRevocationEndpoint(revocationEndpoint string) *AuthorizationServerMetadata {
	m.RevocationEndpoint = revocationEndpoint
	return m
}

// WithScopesSupported sets m's scopes_supported. Returns m.
func (m *AuthorizationServerMetadata) WithScopesSupported(scopes ...string) *AuthorizationServerMetadata {
	m.ScopesSupported = scopes
	return m
}

// WithUserinfoEndpoint sets m's userinfo_endpoint (OIDC Core §5.3).
// Returns m.
func (m *AuthorizationServerMetadata) WithUserinfoEndpoint(userinfoEndpoint string) *AuthorizationServerMetadata {
	m.UserinfoEndpoint = userinfoEndpoint
	return m
}
