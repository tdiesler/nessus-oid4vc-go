package protocol

// CredentialIssuerMetadata ============================================================================================

// CredentialIssuerMetadata is the subset of an OID4VCI Credential Issuer
// Metadata document (OID4VCI §12.2.4), served at
// /.well-known/openid-credential-issuer (OID4VCI §12.2.2), this project
// builds and consumes: the issuer's Credential and Nonce Endpoints, the
// authorization server(s) protecting them, and the credential
// configurations it can issue, keyed by credential_configuration_id.
type CredentialIssuerMetadata struct {
	CredentialIssuer                  string                                      `json:"credential_issuer"`
	CredentialEndpoint                string                                      `json:"credential_endpoint"`
	NonceEndpoint                     string                                      `json:"nonce_endpoint,omitempty"`
	AuthorizationServers              []string                                    `json:"authorization_servers,omitempty"`
	CredentialConfigurationsSupported map[string]CredentialConfigurationSupported `json:"credential_configurations_supported"`
}

// NewCredentialIssuerMetadata constructs a CredentialIssuerMetadata for
// credentialIssuer, serving credentialEndpoint and supporting
// configurations, keyed by credential_configuration_id.
func NewCredentialIssuerMetadata(credentialIssuer, credentialEndpoint string, configurations map[string]CredentialConfigurationSupported) *CredentialIssuerMetadata {
	return &CredentialIssuerMetadata{
		CredentialIssuer:                  credentialIssuer,
		CredentialEndpoint:                credentialEndpoint,
		CredentialConfigurationsSupported: configurations,
	}
}

// WithAuthorizationServers sets m's authorization_servers. Returns m.
func (m *CredentialIssuerMetadata) WithAuthorizationServers(authorizationServers ...string) *CredentialIssuerMetadata {
	m.AuthorizationServers = authorizationServers
	return m
}

// WithNonceEndpoint sets m's nonce_endpoint (OID4VCI §7). Returns m.
func (m *CredentialIssuerMetadata) WithNonceEndpoint(nonceEndpoint string) *CredentialIssuerMetadata {
	m.NonceEndpoint = nonceEndpoint
	return m
}

// CredentialConfigurationSupported ====================================================================================

// CredentialConfigurationSupported is one entry of a
// CredentialIssuerMetadata's credential_configurations_supported map
// (OID4VCI §12.2.4): the format and credential type issued under this id,
// the scope that grants it, and the issuer's signing, proof, and claim
// capabilities for it. Vct applies to the dc+sd-jwt format (OID4VCI
// Appendix A.3.2), CredentialDefinition to jwt_vc_json (OID4VCI Appendix
// A.1.1).
type CredentialConfigurationSupported struct {
	Format                               string                        `json:"format"`
	Scope                                string                        `json:"scope,omitempty"`
	Vct                                  string                        `json:"vct,omitempty"`
	CryptographicBindingMethodsSupported []string                      `json:"cryptographic_binding_methods_supported,omitempty"`
	CredentialSigningAlgValuesSupported  []string                      `json:"credential_signing_alg_values_supported,omitempty"`
	ProofTypesSupported                  map[string]ProofTypeSupported `json:"proof_types_supported,omitempty"`
	CredentialDefinition                 *CredentialDefinition         `json:"credential_definition,omitempty"`
	CredentialMetadata                   *CredentialMetadataSupported  `json:"credential_metadata,omitempty"`
}

// NewCredentialConfigurationSupported constructs a
// CredentialConfigurationSupported of format, granted by scope.
func NewCredentialConfigurationSupported(format, scope string) *CredentialConfigurationSupported {
	return &CredentialConfigurationSupported{Format: format, Scope: scope}
}

// WithCredentialDefinition sets c's credential_definition. Returns c.
func (c *CredentialConfigurationSupported) WithCredentialDefinition(definition CredentialDefinition) *CredentialConfigurationSupported {
	c.CredentialDefinition = &definition
	return c
}

// WithCredentialMetadata sets c's credential_metadata. Returns c.
func (c *CredentialConfigurationSupported) WithCredentialMetadata(metadata CredentialMetadataSupported) *CredentialConfigurationSupported {
	c.CredentialMetadata = &metadata
	return c
}

// WithCredentialSigningAlgValuesSupported sets c's
// credential_signing_alg_values_supported. Returns c.
func (c *CredentialConfigurationSupported) WithCredentialSigningAlgValuesSupported(algs ...string) *CredentialConfigurationSupported {
	c.CredentialSigningAlgValuesSupported = algs
	return c
}

// WithCryptographicBindingMethodsSupported sets c's
// cryptographic_binding_methods_supported. Returns c.
func (c *CredentialConfigurationSupported) WithCryptographicBindingMethodsSupported(methods ...string) *CredentialConfigurationSupported {
	c.CryptographicBindingMethodsSupported = methods
	return c
}

// WithProofTypesSupported sets c's proof_types_supported. Returns c.
func (c *CredentialConfigurationSupported) WithProofTypesSupported(proofTypes map[string]ProofTypeSupported) *CredentialConfigurationSupported {
	c.ProofTypesSupported = proofTypes
	return c
}

// WithVct sets c's vct. Returns c.
func (c *CredentialConfigurationSupported) WithVct(vct string) *CredentialConfigurationSupported {
	c.Vct = vct
	return c
}

// CredentialDefinition ================================================================================================

// CredentialDefinition names a jwt_vc_json credential's W3C Verifiable
// Credential types (OID4VCI Appendix A.1.1) — the format's analog of an
// SD-JWT VC's vct.
type CredentialDefinition struct {
	Type []string `json:"type"`
}

// NewCredentialDefinition constructs a CredentialDefinition of the W3C
// Verifiable Credential types.
func NewCredentialDefinition(types ...string) CredentialDefinition {
	return CredentialDefinition{Type: types}
}

// CredentialMetadataSupported =========================================================================================

// CredentialMetadataSupported is a credential configuration's
// credential_metadata (OID4VCI §12.2.4): the claims it carries.
type CredentialMetadataSupported struct {
	Claims []ClaimMetadata `json:"claims,omitempty"`
}

// NewCredentialMetadataSupported constructs a CredentialMetadataSupported
// carrying claims.
func NewCredentialMetadataSupported(claims ...ClaimMetadata) CredentialMetadataSupported {
	return CredentialMetadataSupported{Claims: claims}
}

// ClaimMetadata =======================================================================================================

// ClaimMetadata describes one claim a credential configuration carries
// (OID4VCI Appendix B.2), by its path into the credential's claim
// structure — flat for an SD-JWT VC, nested under "credentialSubject" for
// a jwt_vc_json credential.
type ClaimMetadata struct {
	Path      []string `json:"path"`
	Mandatory bool     `json:"mandatory,omitempty"`
}

// NewClaimMetadata constructs a non-mandatory ClaimMetadata for the claim
// at path.
func NewClaimMetadata(path ...string) ClaimMetadata {
	return ClaimMetadata{Path: path}
}

// ProofTypeSupported ==================================================================================================

// ProofTypeSupported is one entry of a credential configuration's
// proof_types_supported map (OID4VCI §12.2.4), keyed by proof type (e.g.
// "jwt"), naming the signing algorithms the issuer verifies for it.
type ProofTypeSupported struct {
	ProofSigningAlgValuesSupported []string `json:"proof_signing_alg_values_supported"`
}

// NewProofTypeSupported constructs a ProofTypeSupported verifying the
// signing algorithms algs.
func NewProofTypeSupported(algs ...string) ProofTypeSupported {
	return ProofTypeSupported{ProofSigningAlgValuesSupported: algs}
}
