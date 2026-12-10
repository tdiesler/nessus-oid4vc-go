package common

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAppConfigLoading(t *testing.T) {
	cfg, err := GetAppConfig()
	require.NoError(t, err)
	require.Equal(t, "http://192.168.0.30:30820", cfg.VaultAddr)
	require.NotEmptyf(t, cfg.RootToken, "no root token")
	require.Equal(t, "oid4vc-client", cfg.OidcClient)
	require.Equal(t, "oid4vc", cfg.OidcProvider)
	require.Equal(t, "http://localhost:8400/callback", cfg.RedirectUri)
	require.Equal(t, "http://127.0.0.1:9000", cfg.Oid4vciAddr)
	require.Equal(t, map[string]string{"checkin": "postgres://localhost:30543/checkin?sslmode=disable"}, cfg.Databases)
	require.Equal(t, NewCheckinConfig("http://localhost:30910", "", "http://localhost:30900",
		"postgres://localhost:30543/checkin?sslmode=disable", "checkin-query.json", "max", "").WithGate("B7"), cfg.Checkin)
	require.Equal(t, NewGateConfig("http://localhost:30920", "", "http://localhost:30900", "gate-query.json", "B7"), cfg.Gate)

	claims := []string{"id", "email", "firstName", "familyName"}
	ticketClaims := []string{"ticketRef", "passengerName", "flightNumber", "route", "departureDateTime"}
	ticketMapper := ClaimsMapperConfig{Type: ClaimsMapperKv, Path: "airline/{subject}/airline_ticket"}
	boardingClaims := []string{"boardingRef", "passengerName", "flightNumber", "seat", "boardingGroup", "gate", "departureDateTime"}
	boardingMapper := ClaimsMapperConfig{
		Type:     ClaimsMapperDatabase,
		Database: "checkin",
		Role:     "checkin-desk",
		Query: `SELECT boarding_ref AS "boardingRef", passenger_name AS "passengerName", flight_number AS "flightNumber",` +
			` seat, boarding_group AS "boardingGroup", gate, departure_date_time AS "departureDateTime"` +
			` FROM boarding_passes WHERE passenger = $1`,
	}
	require.Equal(t, []CredentialConfig{
		{Id: "natural_person_sd", Format: "dc+sd-jwt", Vct: "NaturalPerson", Claims: claims, ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperKv, Path: "subjects/{subject}/natural_person"}},
		{Id: "natural_person_jwt", Format: "jwt_vc_json", Vct: "NaturalPerson", Claims: claims, ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperKv, Path: "subjects/{subject}/natural_person"}},
		{Id: "airline_ticket_sd", Format: "dc+sd-jwt", Vct: "AirlineTicket", Claims: ticketClaims, ClaimsMapper: ticketMapper, OfferRequired: true},
		{Id: "airline_ticket_jwt", Format: "jwt_vc_json", Vct: "AirlineTicket", Claims: ticketClaims, ClaimsMapper: ticketMapper, OfferRequired: true},
		{Id: "boarding_pass_sd", Format: "dc+sd-jwt", Vct: "BoardingPass", Claims: boardingClaims, ClaimsMapper: boardingMapper, OfferRequired: true},
		{Id: "boarding_pass_jwt", Format: "jwt_vc_json", Vct: "BoardingPass", Claims: boardingClaims, ClaimsMapper: boardingMapper, OfferRequired: true},
	}, cfg.CredentialConfigurations)
	require.Equal(t, []ScopeConfig{
		{Name: "natural_person", CredentialConfigurationIds: []string{"natural_person_sd", "natural_person_jwt"}},
	}, cfg.Scopes)
}

// TestDatabasesEnvOverride confirms a database connection's own
// environment variable overrides its configured URL, for the check-in
// service's database too.
func TestDatabasesEnvOverride(t *testing.T) {
	t.Setenv("NESSUS_OID4VC_DATABASES_CHECKIN", "postgres://postgres:5432/checkin")
	cfg, err := NewAppConfig()
	require.NoError(t, err)
	require.Equal(t, "postgres://postgres:5432/checkin", cfg.Databases["checkin"])
	require.Equal(t, "postgres://postgres:5432/checkin", cfg.Checkin.DbUrl)
}

func TestValidateCredentialConfigurations(t *testing.T) {
	kvMapper := ClaimsMapperConfig{Type: ClaimsMapperKv, Path: "subjects/{subject}/natural_person"}
	validConfig := CredentialConfig{Id: "natural_person_sd", Format: "dc+sd-jwt", Vct: "NaturalPerson", ClaimsMapper: kvMapper}

	cases := []struct {
		name      string
		cfg       AppConfig
		wantError string
	}{
		{
			name: "valid",
			cfg: AppConfig{
				CredentialConfigurations: []CredentialConfig{validConfig},
				Scopes:                   []ScopeConfig{{Name: "natural_person", CredentialConfigurationIds: []string{"natural_person_sd"}}},
			},
		},
		{
			name:      "duplicate credential configuration id",
			cfg:       AppConfig{CredentialConfigurations: []CredentialConfig{validConfig, validConfig}},
			wantError: `duplicate id "natural_person_sd"`,
		},
		{
			name:      "credential configuration missing format",
			cfg:       AppConfig{CredentialConfigurations: []CredentialConfig{{Id: "x", Vct: "X", ClaimsMapper: kvMapper}}},
			wantError: "format is required",
		},
		{
			name: "entity claims mapper",
			cfg: AppConfig{CredentialConfigurations: []CredentialConfig{
				{Id: "x", Format: "dc+sd-jwt", Vct: "X", ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperEntity}},
			}},
		},
		{
			name:      "missing claims mapper",
			cfg:       AppConfig{CredentialConfigurations: []CredentialConfig{{Id: "x", Format: "dc+sd-jwt", Vct: "X"}}},
			wantError: `unknown claims mapper type ""`,
		},
		{
			name:      "kv claims mapper without path",
			cfg:       AppConfig{CredentialConfigurations: []CredentialConfig{{Id: "x", Format: "dc+sd-jwt", Vct: "X", ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperKv}}}},
			wantError: `claims mapper "kv" requires a path containing {subject}`,
		},
		{
			name:      "entity claims mapper with path",
			cfg:       AppConfig{CredentialConfigurations: []CredentialConfig{{Id: "x", Format: "dc+sd-jwt", Vct: "X", ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperEntity, Path: "subjects"}}}},
			wantError: `claims mapper "entity" takes no path`,
		},
		{
			name: "database claims mapper",
			cfg: AppConfig{Databases: map[string]string{"db": "postgres://db/x"}, CredentialConfigurations: []CredentialConfig{
				{Id: "x", Format: "dc+sd-jwt", Vct: "X", ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperDatabase, Database: "db", Role: "r", Query: "SELECT 1"}},
			}},
		},
		{
			name:      "database claims mapper without query",
			cfg:       AppConfig{Databases: map[string]string{"db": "postgres://db/x"}, CredentialConfigurations: []CredentialConfig{{Id: "x", Format: "dc+sd-jwt", Vct: "X", ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperDatabase, Database: "db", Role: "r"}}}},
			wantError: `claims mapper "database" requires a database, role, and query`,
		},
		{
			name:      "database claims mapper with undeclared database",
			cfg:       AppConfig{CredentialConfigurations: []CredentialConfig{{Id: "x", Format: "dc+sd-jwt", Vct: "X", ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperDatabase, Database: "db", Role: "r", Query: "SELECT 1"}}}},
			wantError: `claims mapper "database" names undeclared database "db"`,
		},
		{
			name: "duplicate scope name",
			cfg: AppConfig{
				CredentialConfigurations: []CredentialConfig{validConfig},
				Scopes: []ScopeConfig{
					{Name: "natural_person", CredentialConfigurationIds: []string{"natural_person_sd"}},
					{Name: "natural_person", CredentialConfigurationIds: []string{"natural_person_sd"}},
				},
			},
			wantError: `duplicate name "natural_person"`,
		},
		{
			name: "scope references undeclared credential configuration id",
			cfg: AppConfig{
				CredentialConfigurations: []CredentialConfig{validConfig},
				Scopes:                   []ScopeConfig{{Name: "natural_person", CredentialConfigurationIds: []string{"does_not_exist"}}},
			},
			wantError: `undeclared credential_configuration_id "does_not_exist"`,
		},
		{
			name: "scope grants offer-required credential configuration",
			cfg: AppConfig{
				CredentialConfigurations: []CredentialConfig{{Id: "x", Format: "dc+sd-jwt", Vct: "X", ClaimsMapper: kvMapper, OfferRequired: true}},
				Scopes:                   []ScopeConfig{{Name: "x", CredentialConfigurationIds: []string{"x"}}},
			},
			wantError: `credential_configuration_id "x" requires a credential offer`,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.cfg.validateCredentialConfigurations()
			if c.wantError == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, c.wantError)
			}
		})
	}
}
