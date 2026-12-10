package common

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"
)

type AppConfig struct {
	VaultAddr string
	RootToken string

	// VaultKubernetesRole is the Vault Kubernetes auth role the issuer logs
	// in with, using its pod's service account token; empty uses RootToken.
	VaultKubernetesRole string

	OidcClient   string
	OidcProvider string
	RedirectUri  string

	// Oid4vciAddr is the issuer's public URL — its identifier, and the base
	// of its endpoints — and Oid4vciBind the address it listens on, the
	// public URL's host when empty.
	Oid4vciAddr string
	Oid4vciBind string

	CredentialConfigurations []CredentialConfig
	Scopes                   []ScopeConfig

	// Databases are Postgres connection URLs by name, each overridable by
	// its own environment variable (e.g. NESSUS_OID4VC_DATABASES_CHECKIN).
	Databases map[string]string

	Checkin CheckinConfig
	Gate    GateConfig
}

func NewAppConfig() (*AppConfig, error) {

	v := viper.New()
	v.SetConfigFile(configFile())
	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("common: read %s: %w", v.ConfigFileUsed(), err)
	}

	// NESSUS_OID4VC_ is this project's own env var prefix: any common key
	// picks up a matching env var automatically (e.g. Vault.OIDCClientID ->
	// NESSUS_OID4VC_VAULT_OIDCCLIENTID), no per-field binding needed.
	v.SetEnvPrefix("NESSUS_OID4VC")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	// Vault.Addr/RootToken instead follow Vault's own CLI env var
	// conventions, so existing VAULT_ADDR/VAULT_ROOT_TOKEN keep working.
	if err := v.BindEnv("Vault.Addr", "VAULT_ADDR"); err != nil {
		return nil, err
	}
	if err := v.BindEnv("Vault.RootToken", "VAULT_ROOT_TOKEN"); err != nil {
		return nil, err
	}

	cfg := &AppConfig{
		VaultAddr:           v.GetString("Vault.Addr"),
		RootToken:           v.GetString("Vault.RootToken"),
		VaultKubernetesRole: v.GetString("Vault.KubernetesRole"),
		OidcClient:          v.GetString("Vault.OIDCClient"),
		OidcProvider:        v.GetString("Vault.OIDCProvider"),
		RedirectUri:         v.GetString("Vault.RedirectURI"),
		Oid4vciAddr:         v.GetString("Oid4vci.Addr"),
		Oid4vciBind:         v.GetString("Oid4vci.Bind"),
	}
	if cfg.VaultAddr == "" {
		return nil, fmt.Errorf("Vault.Addr is required (set it in %s or VAULT_ADDR)", v.ConfigFileUsed())
	}

	// Credential configurations and their granting scopes.
	if err := v.UnmarshalKey("CredentialConfigurations", &cfg.CredentialConfigurations); err != nil {
		return nil, fmt.Errorf("common: decode CredentialConfigurations: %w", err)
	}
	if err := v.UnmarshalKey("Scopes", &cfg.Scopes); err != nil {
		return nil, fmt.Errorf("common: decode Scopes: %w", err)
	}

	// Database connections, each resolved through its own key for env overrides
	cfg.Databases = map[string]string{}
	for name := range v.GetStringMapString("Databases") {
		cfg.Databases[name] = v.GetString("Databases." + name)
	}

	// The check-in service
	cfg.Checkin = NewCheckinConfig(v.GetString("Checkin.Addr"), v.GetString("Checkin.Bind"), v.GetString("Checkin.IssuerUrl"),
		cfg.Databases[v.GetString("Checkin.Database")], v.GetString("Checkin.DcqlQuery"), v.GetString("Checkin.VaultUser"),
		v.GetString("Checkin.VaultPassword")).WithVaultKubernetesRole(cfg.VaultKubernetesRole).WithGate(v.GetString("Gate.Name"))

	// The boarding gate service
	cfg.Gate = NewGateConfig(v.GetString("Gate.Addr"), v.GetString("Gate.Bind"), v.GetString("Gate.IssuerUrl"),
		v.GetString("Gate.DcqlQuery"), v.GetString("Gate.Name"))
	if err := cfg.validateCredentialConfigurations(); err != nil {
		return nil, err
	}

	return cfg, nil
}

func GetAppConfig() (*AppConfig, error) {
	if appConfig == nil {
		appcfg, err := NewAppConfig()
		if err != nil {
			return nil, err
		}
		appConfig = appcfg
	}
	return appConfig, nil
}

// CredentialConfigurationById returns cfg's CredentialConfig for id, and
// whether one is declared.
func (cfg *AppConfig) CredentialConfigurationById(id string) (CredentialConfig, bool) {
	for _, cc := range cfg.CredentialConfigurations {
		if cc.Id == id {
			return cc, true
		}
	}
	return CredentialConfig{}, false
}

// CredentialConfigurationIdsForScope resolves scope — a space-separated
// OAuth scope string, as sent in an authorization request — to the
// credential_configuration_ids it grants per cfg.Scopes, in declaration
// order and without duplicates. A scope value with no matching ScopeConfig
// is ignored.
func (cfg *AppConfig) CredentialConfigurationIdsForScope(scope string) []string {
	seen := make(map[string]bool)
	var ids []string
	for _, name := range strings.Fields(scope) {
		for _, sc := range cfg.Scopes {
			if sc.Name != name {
				continue
			}
			for _, id := range sc.CredentialConfigurationIds {
				if !seen[id] {
					seen[id] = true
					ids = append(ids, id)
				}
			}
		}
	}
	return ids
}

// Private -------------------------------------------------------------------------------------------------------------

var appConfig *AppConfig

// validateCredentialConfigurations checks cfg's CredentialConfigurations
// and Scopes for internal consistency: unique, non-empty credential
// configuration ids and scope names, a known claims mapper type per
// credential configuration — with a path naming the subject for a kv
// mapper only, and a declared database, role, and query for a database
// mapper — and every
// scope's CredentialConfigurationIds resolving to a declared credential
// configuration that doesn't require an offer.
func (cfg *AppConfig) validateCredentialConfigurations() error {

	ids := make(map[string]bool, len(cfg.CredentialConfigurations))
	offerRequired := make(map[string]bool)
	for _, cc := range cfg.CredentialConfigurations {
		if cc.Id == "" {
			return fmt.Errorf("common: CredentialConfigurations: id is required")
		}
		if ids[cc.Id] {
			return fmt.Errorf("common: CredentialConfigurations: duplicate id %q", cc.Id)
		}
		if cc.Format == "" {
			return fmt.Errorf("common: CredentialConfigurations[%s]: format is required", cc.Id)
		}
		if cc.Vct == "" {
			return fmt.Errorf("common: CredentialConfigurations[%s]: vct is required", cc.Id)
		}
		switch mapper := cc.ClaimsMapper; mapper.Type {
		case ClaimsMapperKv:
			if !strings.Contains(mapper.Path, ClaimsMapperSubject) {
				return fmt.Errorf("common: CredentialConfigurations[%s]: claims mapper %q requires a path containing %s", cc.Id, mapper.Type, ClaimsMapperSubject)
			}
		case ClaimsMapperEntity:
			if mapper.Path != "" {
				return fmt.Errorf("common: CredentialConfigurations[%s]: claims mapper %q takes no path", cc.Id, mapper.Type)
			}
		case ClaimsMapperDatabase:
			if mapper.Role == "" || mapper.Query == "" {
				return fmt.Errorf("common: CredentialConfigurations[%s]: claims mapper %q requires a database, role, and query", cc.Id, mapper.Type)
			}
			if _, ok := cfg.Databases[mapper.Database]; !ok {
				return fmt.Errorf("common: CredentialConfigurations[%s]: claims mapper %q names undeclared database %q", cc.Id, mapper.Type, mapper.Database)
			}
		default:
			return fmt.Errorf("common: CredentialConfigurations[%s]: unknown claims mapper type %q", cc.Id, mapper.Type)
		}
		ids[cc.Id] = true
		offerRequired[cc.Id] = cc.OfferRequired
	}

	names := make(map[string]bool, len(cfg.Scopes))
	for _, scope := range cfg.Scopes {
		if scope.Name == "" {
			return fmt.Errorf("common: Scopes: name is required")
		}
		if names[scope.Name] {
			return fmt.Errorf("common: Scopes: duplicate name %q", scope.Name)
		}
		if len(scope.CredentialConfigurationIds) == 0 {
			return fmt.Errorf("common: Scopes[%s]: at least one credential_configuration_id is required", scope.Name)
		}
		for _, id := range scope.CredentialConfigurationIds {
			if !ids[id] {
				return fmt.Errorf("common: Scopes[%s]: undeclared credential_configuration_id %q", scope.Name, id)
			}
			if offerRequired[id] {
				return fmt.Errorf("common: Scopes[%s]: credential_configuration_id %q requires a credential offer", scope.Name, id)
			}
		}
		names[scope.Name] = true
	}

	return nil
}

// configFile returns the config file path: common/oid4vc-config.yml under
// NESSUS_OID4VC_HOME, falling back to the process' working directory when unset.
func configFile() string {
	return filepath.Join(os.Getenv("NESSUS_OID4VC_HOME"), "config", "oid4vc-config.yml")
}

// Functions -----------------------------------------------------------------------------------------------------------

// ConfigDir returns the directory holding this project's config files.
func ConfigDir() string {
	return filepath.Dir(configFile())
}

// HomeDir discovers NESSUS_OID4VC_HOME as the repo root — the nearest
// ancestor of the working directory containing go.mod.
func HomeDir() string {
	homeDir := os.Getenv("NESSUS_OID4VC_HOME")
	if homeDir == "" {
		dir, _ := os.Getwd()
		for {
			if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
		homeDir = dir
		_ = os.Setenv("NESSUS_OID4VC_HOME", homeDir)
	}
	return homeDir
}
