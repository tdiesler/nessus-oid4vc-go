package common

// ClaimsMapperConfig.Type values naming where a credential configuration's
// claim values come from.
const (
	ClaimsMapperDatabase = "database"
	ClaimsMapperEntity   = "entity"
	ClaimsMapperKv       = "kv"
)

// ClaimsMapperSubject is the placeholder a kv claims mapper's Path names
// the credential subject's username with.
const ClaimsMapperSubject = "{subject}"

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
// come from, read with a Vault token: ClaimsMapperKv reads the KV record at
// secret/<Path>, with Path's ClaimsMapperSubject placeholder replaced by
// the subject's username (e.g. subjects/{subject}/natural_person);
// ClaimsMapperEntity reads the subject's Vault Identity entity metadata;
// ClaimsMapperDatabase connects to the Postgres database at Url with
// credentials from Vault's database secrets engine role Role, and runs
// Query with the subject's username as its $1 parameter — its one result
// row's columns, by name, are the claims.
type ClaimsMapperConfig struct {
	Type  string
	Path  string
	Url   string
	Role  string
	Query string
}

// ScopeConfig ==================================================================================================================

// ScopeConfig is an OAuth scope and the credential_configuration_ids it
// grants — an N:M mapping between scopes and CredentialConfig entries.
type ScopeConfig struct {
	Name                       string
	CredentialConfigurationIds []string
}

// TrustedIssuerConfig =========================================================================================================

// TrustedIssuerConfig is a further credential issuer the verifier accepts
// credentials from, beyond the issuer it's served alongside: its Issuer
// identifier, as credentials name it in their "iss" claim, and the JwksUri
// its signing keys are published at.
type TrustedIssuerConfig struct {
	Issuer  string
	JwksUri string
}
