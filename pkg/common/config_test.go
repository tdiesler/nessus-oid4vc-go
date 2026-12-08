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
	require.Equal(t, []TrustedIssuerConfig{{Issuer: "http://127.0.0.1:9000", JwksUri: "http://127.0.0.1:9000/jwks.json"}}, cfg.TrustedIssuers)

	claims := []string{"id", "email", "firstName", "familyName"}
	ticketClaims := []string{"ticketRef", "passengerName", "flightNumber", "route", "departureDateTime"}
	ticketMapper := ClaimsMapperConfig{Type: ClaimsMapperKv, Path: "airline/{subject}/airline_ticket"}
	require.Equal(t, []CredentialConfig{
		{Id: "natural_person_sd", Format: "dc+sd-jwt", Vct: "NaturalPerson", Claims: claims, ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperKv, Path: "subjects/{subject}/natural_person"}},
		{Id: "natural_person_jwt", Format: "jwt_vc_json", Vct: "NaturalPerson", Claims: claims, ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperKv, Path: "subjects/{subject}/natural_person"}},
		{Id: "airline_ticket_sd", Format: "dc+sd-jwt", Vct: "AirlineTicket", Claims: ticketClaims, ClaimsMapper: ticketMapper},
		{Id: "airline_ticket_jwt", Format: "jwt_vc_json", Vct: "AirlineTicket", Claims: ticketClaims, ClaimsMapper: ticketMapper},
	}, cfg.CredentialConfigurations)
	require.Equal(t, []ScopeConfig{
		{Name: "natural_person", CredentialConfigurationIds: []string{"natural_person_sd", "natural_person_jwt"}},
	}, cfg.Scopes)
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
			cfg: AppConfig{CredentialConfigurations: []CredentialConfig{
				{Id: "x", Format: "dc+sd-jwt", Vct: "X", ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperDatabase, Url: "postgres://db/x", Role: "r", Query: "SELECT 1"}},
			}},
		},
		{
			name:      "database claims mapper without query",
			cfg:       AppConfig{CredentialConfigurations: []CredentialConfig{{Id: "x", Format: "dc+sd-jwt", Vct: "X", ClaimsMapper: ClaimsMapperConfig{Type: ClaimsMapperDatabase, Url: "postgres://db/x", Role: "r"}}}},
			wantError: `claims mapper "database" requires a url, role, and query`,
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
