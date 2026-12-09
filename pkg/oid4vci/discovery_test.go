package oid4vci

import (
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// TestAuthorizationServerMetadataFromConfig builds the authorization
// server metadata document from a minimal config, confirming its issuer
// and that ScopesSupported lists openid and profile ahead of the
// configured scopes.
func TestAuthorizationServerMetadataFromConfig(t *testing.T) {
	cfg := &co.AppConfig{
		Scopes: []co.ScopeConfig{
			{Name: "natural_person", CredentialConfigurationIds: []string{"natural_person_sd"}},
		},
	}

	metadata := authorizationServerMetadata("https://issuer.test", cfg)

	require.Equal(t, "https://issuer.test", metadata.Issuer)
	require.Equal(t, []string{"openid", "profile", "natural_person"}, metadata.ScopesSupported)
}

// TestCredentialIssuerMetadata fetches the real /.well-known/openid-credential-issuer
// document over HTTP and checks it carries every field a wallet needs to
// drive the Credential Endpoint without hardcoding its URL shape:
// credential_endpoint/nonce_endpoint/authorization_servers built from the
// server's issuer identity (not its bind address), and each credential
// configuration's claims, signing/proof capabilities, and format-specific
// vct/credential_definition.
func TestCredentialIssuerMetadata(t *testing.T) {

	oauth, err := NewOAuthClient()
	require.NoError(t, err)

	metadata, err := oauth.FetchCredentialIssuerMetadata()
	require.NoError(t, err)

	require.Equal(t, testIssuer, metadata.CredentialIssuer)
	require.Equal(t, testIssuer+"/credential", metadata.CredentialEndpoint)
	require.Equal(t, testIssuer+"/nonce", metadata.NonceEndpoint)
	require.Equal(t, []string{testIssuer}, metadata.AuthorizationServers)

	claims := []string{"id", "email", "firstName", "familyName"}
	expectedSd := expectedConfiguration("dc+sd-jwt", "natural_person", claimMetadata(claims, nil)).
		WithVct("NaturalPerson")
	require.Equal(t, *expectedSd, metadata.CredentialConfigurationsSupported["natural_person_sd"])

	expectedJwt := expectedConfiguration("jwt_vc_json", "natural_person", claimMetadata(claims, []string{"credentialSubject"})).
		WithCredentialDefinition(protocol.NewCredentialDefinition("VerifiableCredential", "NaturalPerson"))
	require.Equal(t, *expectedJwt, metadata.CredentialConfigurationsSupported["natural_person_jwt"])

	// Offer-only configurations: granted by no scope
	ticketClaims := []string{"ticketRef", "passengerName", "flightNumber", "route", "departureDateTime"}
	expectedTicketSd := expectedConfiguration("dc+sd-jwt", "", claimMetadata(ticketClaims, nil)).
		WithVct("AirlineTicket")
	require.Equal(t, *expectedTicketSd, metadata.CredentialConfigurationsSupported["airline_ticket_sd"])

	expectedTicketJwt := expectedConfiguration("jwt_vc_json", "", claimMetadata(ticketClaims, []string{"credentialSubject"})).
		WithCredentialDefinition(protocol.NewCredentialDefinition("VerifiableCredential", "AirlineTicket"))
	require.Equal(t, *expectedTicketJwt, metadata.CredentialConfigurationsSupported["airline_ticket_jwt"])

	boardingClaims := []string{"boardingRef", "passengerName", "flightNumber", "seat", "boardingGroup", "gate", "departureDateTime"}
	expectedBoardingSd := expectedConfiguration("dc+sd-jwt", "", claimMetadata(boardingClaims, nil)).
		WithVct("BoardingPass")
	require.Equal(t, *expectedBoardingSd, metadata.CredentialConfigurationsSupported["boarding_pass_sd"])
}

// TestCredentialIssuerMetadataFromConfig builds the credential issuer
// metadata document from a config with one dc+sd-jwt and one jwt_vc_json
// configuration, confirming the endpoints derived from the issuer and each
// configuration's format-specific entry.
func TestCredentialIssuerMetadataFromConfig(t *testing.T) {
	cfg := &co.AppConfig{
		CredentialConfigurations: []co.CredentialConfig{
			{Id: "natural_person_sd", Format: "dc+sd-jwt", Vct: "NaturalPersonCredential", Claims: []string{"email"}},
			{Id: "natural_person_jwt", Format: "jwt_vc_json", Vct: "NaturalPersonCredential", Claims: []string{"email"}},
		},
		Scopes: []co.ScopeConfig{
			{Name: "natural_person", CredentialConfigurationIds: []string{"natural_person_sd", "natural_person_jwt"}},
		},
	}

	metadata := credentialIssuerMetadata("https://issuer.test", cfg)

	require.Equal(t, "https://issuer.test", metadata.CredentialIssuer)
	require.Equal(t, "https://issuer.test/credential", metadata.CredentialEndpoint)
	require.Equal(t, "https://issuer.test/nonce", metadata.NonceEndpoint)
	require.Equal(t, []string{"https://issuer.test"}, metadata.AuthorizationServers)
	expectedSd := expectedConfiguration("dc+sd-jwt", "natural_person", claimMetadata([]string{"email"}, nil)).
		WithVct("NaturalPersonCredential")
	expectedJwt := expectedConfiguration("jwt_vc_json", "natural_person", claimMetadata([]string{"email"}, []string{"credentialSubject"})).
		WithCredentialDefinition(protocol.NewCredentialDefinition("VerifiableCredential", "NaturalPersonCredential"))
	require.Equal(t, map[string]protocol.CredentialConfigurationSupported{
		"natural_person_sd":  *expectedSd,
		"natural_person_jwt": *expectedJwt,
	}, metadata.CredentialConfigurationsSupported)
}

// Private ---------------------------------------------------------------------------------------------------------------

// claimMetadata builds the []protocol.ClaimMetadata expected for claims, each
// nested under prefix.
func claimMetadata(claims, prefix []string) []protocol.ClaimMetadata {
	out := make([]protocol.ClaimMetadata, len(claims))
	for i, name := range claims {
		out[i] = protocol.NewClaimMetadata(append(append([]string{}, prefix...), name)...)
	}
	return out
}

// expectedConfiguration builds the credential configuration expected for
// format, granted by scope and carrying claims, with this issuer's fixed
// binding, signing, and proof capabilities.
func expectedConfiguration(format, scope string, claims []protocol.ClaimMetadata) *protocol.CredentialConfigurationSupported {
	return protocol.NewCredentialConfigurationSupported(format, scope).
		WithCryptographicBindingMethodsSupported("jwk").
		WithCredentialSigningAlgValuesSupported("ES256").
		WithProofTypesSupported(map[string]protocol.ProofTypeSupported{"jwt": protocol.NewProofTypeSupported("ES256")}).
		WithCredentialMetadata(protocol.NewCredentialMetadataSupported(claims...))
}
