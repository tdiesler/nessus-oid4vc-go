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
// their values come from. OfferRequired has it issue only through a
// credential offer: no ScopeConfig may grant it, so a self-service login
// never authorizes it.
type CredentialConfig struct {
	Id            string
	Format        string
	Vct           string
	Claims        []string
	ClaimsMapper  ClaimsMapperConfig
	OfferRequired bool
}

// ClaimsMapperConfig ==========================================================================================================

// ClaimsMapperConfig names where a credential configuration's claim values
// come from, read with a Vault token: ClaimsMapperKv reads the KV record at
// secret/<Path>, with Path's ClaimsMapperSubject placeholder replaced by
// the subject's username (e.g. subjects/{subject}/natural_person);
// ClaimsMapperEntity reads the subject's Vault Identity entity metadata;
// ClaimsMapperDatabase connects to the Postgres database Database names
// (see AppConfig.Databases) with
// credentials from Vault's database secrets engine role Role, and runs
// Query with the subject's username as its $1 parameter — its one result
// row's columns, by name, are the claims.
type ClaimsMapperConfig struct {
	Type     string
	Path     string
	Database string
	Role     string
	Query    string
}

// ScopeConfig ==================================================================================================================

// ScopeConfig is an OAuth scope and the credential_configuration_ids it
// grants — an N:M mapping between scopes and CredentialConfig entries.
type ScopeConfig struct {
	Name                       string
	CredentialConfigurationIds []string
}

// CheckinConfig ===============================================================================================================

// CheckinConfig configures the check-in service: its public URL Addr — the
// base of its request endpoint and of its verifier's response_uri — and
// the address it listens on, Bind (Addr's host when empty); the IssuerUrl
// of the vault issuer it trusts and issues boarding passes through; the
// DbUrl of its check-in database (the connection its configured database
// name resolves to, see AppConfig.Databases); the file, relative to the config
// directory, holding the DCQL query it requests presentations with; how
// it logs in to Vault: as itself through the Kubernetes auth role
// VaultKubernetesRole when set, otherwise as the userpass user VaultUser
// with VaultPassword; and the Gate boarding passes are assigned, the
// boarding gate's (see GateConfig).
type CheckinConfig struct {
	Addr          string
	Bind          string
	IssuerUrl     string
	DbUrl         string
	DcqlQuery     string
	VaultUser     string
	VaultPassword string

	VaultKubernetesRole string
	Gate                string
}

// NewCheckinConfig constructs a CheckinConfig logging in to Vault as the
// userpass user vaultUser.
func NewCheckinConfig(addr, bind, issuerUrl, dbUrl, dcqlQuery, vaultUser, vaultPassword string) CheckinConfig {
	return CheckinConfig{Addr: addr, Bind: bind, IssuerUrl: issuerUrl, DbUrl: dbUrl, DcqlQuery: dcqlQuery, VaultUser: vaultUser, VaultPassword: vaultPassword}
}

// WithGate has c assign boarding passes gate. Returns c.
func (c CheckinConfig) WithGate(gate string) CheckinConfig {
	c.Gate = gate
	return c
}

// WithVaultKubernetesRole has c log in to Vault through the Kubernetes auth
// role instead, when non-empty. Returns c.
func (c CheckinConfig) WithVaultKubernetesRole(role string) CheckinConfig {
	c.VaultKubernetesRole = role
	return c
}

// GateConfig ==========================================================================================================

// GateConfig configures the boarding gate service: its public URL Addr —
// the base of its request endpoint and of its verifier's response_uri —
// and the address it listens on, Bind (Addr's host when empty); the
// IssuerUrl of the vault issuer it trusts; the file, relative to the
// config directory, holding the DCQL query it requests presentations
// with; and the gate's Name, which a boarding pass must name.
type GateConfig struct {
	Addr      string
	Bind      string
	IssuerUrl string
	DcqlQuery string
	Name      string
}

// NewGateConfig constructs a GateConfig.
func NewGateConfig(addr, bind, issuerUrl, dcqlQuery, name string) GateConfig {
	return GateConfig{Addr: addr, Bind: bind, IssuerUrl: issuerUrl, DcqlQuery: dcqlQuery, Name: name}
}
