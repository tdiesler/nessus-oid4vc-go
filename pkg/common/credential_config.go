package common

// ClaimsMapperConfig.Type values naming where a credential configuration's
// claim values come from.
const (
	ClaimsMapperEntityMetadata = "entity-metadata"
	ClaimsMapperKv             = "kv"
)

// CredentialConfig ============================================================================================================

// CredentialConfig is one statically declared credential configuration this
// issuer can produce: the format and verifiable credential type a holder
// receives under its Id, the claims it discloses, and the ClaimsMapper
// their values come from.
type CredentialConfig struct {
	Id           string
	Format       string
	Vct          string
	Claims       []string
	ClaimsMapper ClaimsMapperConfig
}

// ClaimsMapperConfig ==========================================================================================================

// ClaimsMapperConfig names where a credential configuration's claim values
// come from, read at issuance with the credential subject's own Vault
// token: ClaimsMapperKv reads the subject's KV record at
// secret/<Path>/<subject>; ClaimsMapperEntityMetadata reads the subject's
// Vault Identity entity metadata.
type ClaimsMapperConfig struct {
	Type string
	Path string
}

// ScopeConfig ==================================================================================================================

// ScopeConfig is an OAuth scope and the credential_configuration_ids it
// grants — an N:M mapping between scopes and CredentialConfig entries.
type ScopeConfig struct {
	Name                       string
	CredentialConfigurationIds []string
}
