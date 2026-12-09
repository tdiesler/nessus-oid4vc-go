package oid4vci

import (
	"fmt"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
)

// TestDatabaseCredentialConfigurationId names the jwt_vc_json credential
// configuration AddTestDatabaseCredentialConfiguration adds, whose claims
// come from the check-in database's boarding passes.
const TestDatabaseCredentialConfigurationId = "boarding_pass_test_jwt"

// TestEntityCredentialConfigurationId names the jwt_vc_json credential
// configuration AddTestEntityCredentialConfiguration adds, whose claims
// come from the subject's Identity entity metadata.
const TestEntityCredentialConfigurationId = "natural_person_entity_jwt"

// AddTestEntityCredentialConfiguration adds the credential configuration
// TestEntityCredentialConfigurationId names to this process' AppConfig,
// unless it is already there. It's called before StartTestIssuer, so the
// entity claims mapper has a configuration to issue through.
func AddTestEntityCredentialConfiguration() error {
	cfg, err := co.GetAppConfig()
	if err != nil {
		return err
	}
	if _, ok := cfg.CredentialConfigurationById(TestEntityCredentialConfigurationId); ok {
		return nil
	}
	cfg.CredentialConfigurations = append(cfg.CredentialConfigurations, co.CredentialConfig{
		Id:           TestEntityCredentialConfigurationId,
		Format:       "jwt_vc_json",
		Vct:          "NaturalPerson",
		Claims:       []string{"id", "email", "firstName", "familyName"},
		ClaimsMapper: co.ClaimsMapperConfig{Type: co.ClaimsMapperEntity},
	})
	return nil
}

// AddTestDatabaseCredentialConfiguration adds the credential configuration
// TestDatabaseCredentialConfigurationId names to this process' AppConfig,
// unless it is already there: a database claims mapper reading the
// check-in database's boarding passes through Postgres' NodePort on
// Vault's host, with check-in desk credentials.
func AddTestDatabaseCredentialConfiguration() error {
	cfg, err := co.GetAppConfig()
	if err != nil {
		return err
	}
	if _, ok := cfg.CredentialConfigurationById(TestDatabaseCredentialConfigurationId); ok {
		return nil
	}
	vaultUrl, err := url.Parse(cfg.VaultAddr)
	if err != nil {
		return err
	}

	// Postgres' NodePort is fixed by helm/values-services.yaml
	cfg.CredentialConfigurations = append(cfg.CredentialConfigurations, co.CredentialConfig{
		Id:     TestDatabaseCredentialConfigurationId,
		Format: "jwt_vc_json",
		Vct:    "BoardingPass",
		Claims: []string{"boardingRef", "passengerName", "flightNumber", "seat", "boardingGroup", "gate", "departureDateTime"},
		ClaimsMapper: co.ClaimsMapperConfig{
			Type: co.ClaimsMapperDatabase,
			Url:  "postgres://" + vaultUrl.Hostname() + ":30543/checkin?sslmode=disable",
			Role: "checkin-desk",
			Query: `SELECT boarding_ref AS "boardingRef", passenger_name AS "passengerName", flight_number AS "flightNumber",
				seat, boarding_group AS "boardingGroup", gate, departure_date_time AS "departureDateTime"
				FROM boarding_passes WHERE passenger = $1`,
		},
	})
	return nil
}

// StartTestIssuer constructs and starts a CredentialIssuer for issuer,
// bound to addr.
func StartTestIssuer(addr string) (*CredentialIssuer, error) {
	ci, err := NewCredentialIssuer(addr, "")
	if err != nil {
		return nil, err
	}
	if err := ci.Start(); err != nil {
		return nil, err
	}
	return ci, nil
}

// StopTestIssuer shuts down ci, ignoring any error — paired with
// StartTestIssuer in a TestMain's teardown.
func StopTestIssuer(ci *CredentialIssuer) {
	_ = ci.Shutdown()
}

// SetupTestIssuer points the holder's vault issuer at addr — this
// package's own test CredentialIssuer, rather than whatever a prior
// manual `oid4vc` run against the real server last left on disk — and
// snapshots wallet.vault.json first, so the caller can restore it.
func SetupTestIssuer(addr string) (*co.FileSnapshot, error) {

	path := filepath.Join(co.HomeDir(), ".config", "wallet.vault.json")
	snapshot, err := co.NewFileSnapshot(path)
	if err != nil {
		return nil, err
	}

	cfg, err := co.GetAppConfig()
	if err != nil {
		return nil, err
	}

	state, err := holder.LoadWalletState()
	if err != nil {
		return nil, err
	}

	issuer := holder.NewIssuer(holder.IssuerVault, addr)
	issuer.RedirectUri = cfg.RedirectUri
	issuer.DefaultClient = cfg.OidcClient
	issuer.DefaultUser = co.UserAlice
	issuer.Users[co.UserAlice] = holder.NewConnection(cfg.OidcClient)
	state.Issuers[holder.IssuerVault] = issuer

	if err := state.SaveWalletState(holder.IssuerVault); err != nil {
		return nil, err
	}
	return snapshot, nil
}

func TakeWalletSnapshot(t *testing.T, alias string) *co.FileSnapshot {
	walletDir := filepath.Join(co.HomeDir(), ".config")
	fileName := fmt.Sprintf("wallet.%s.json", alias)
	snapshot, err := co.NewFileSnapshot(filepath.Join(walletDir, fileName))
	require.NoError(t, err)
	return snapshot
}
