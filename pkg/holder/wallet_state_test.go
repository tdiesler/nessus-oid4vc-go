package holder

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jose-util/generator"
	"github.com/stretchr/testify/require"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

func TestConnectionAddHolderKey(t *testing.T) {
	conn := NewConnection("test-client")

	kid, err := conn.AddHolderKey("")
	require.NoError(t, err)
	require.Equal(t, "es256#1", kid)
	require.Equal(t, "es256#1", conn.DefaultKey)
	require.Len(t, conn.Keys, 1)

	kid, err = conn.AddHolderKey("")
	require.NoError(t, err)
	require.Equal(t, "es256#2", kid)
	require.Len(t, conn.Keys, 2)

	kid, err = conn.AddHolderKey("custom")
	require.NoError(t, err)
	require.Equal(t, "custom", kid)
	require.Equal(t, "custom", conn.DefaultKey)
	require.Len(t, conn.Keys, 3)

	// Re-creating a named key replaces the existing one with that name.
	kid, err = conn.AddHolderKey("custom")
	require.NoError(t, err)
	require.Equal(t, "custom", kid)
	require.Len(t, conn.Keys, 3)
}

// TestConnectionReplaceCredentialOfferURI checks a fetched offer replaces
// its offer uri and supersedes held offers from the same issuer for the
// same credential configurations with the same kind of grant, keeping
// others — including such an offer with the other kind of grant.
func TestConnectionReplaceCredentialOfferURI(t *testing.T) {
	offer := func(issuer string, preAuth bool, configIds ...string) *protocol.CredentialOffer {
		offer := &protocol.CredentialOffer{CredentialIssuer: issuer, CredentialConfigurationIds: configIds}
		if preAuth {
			offer.Grants.PreAuthorizedCode = &protocol.PreAuthorizedCodeGrant{PreAuthorizedCode: "code"}
		}
		return offer
	}
	conn := NewConnection("client")
	older := offer("https://issuer.test", true, "boarding_pass_jwt")
	authCode := offer("https://issuer.test", false, "boarding_pass_jwt")
	ticket := offer("https://issuer.test", true, "airline_ticket_jwt")
	foreign := offer("https://other.test", true, "boarding_pass_jwt")
	conn.CredentialOffers = []*protocol.CredentialOffer{older, authCode, ticket, foreign}
	offerURI := protocol.NewCredentialOfferURI("https://issuer.test/credential-offer", "n")
	conn.AddCredentialOfferURI(offerURI)

	newer := offer("https://issuer.test", true, "boarding_pass_jwt")
	conn.ReplaceCredentialOfferURI(offerURI, newer)
	require.Empty(t, conn.CredentialOfferURIs)
	require.Equal(t, []*protocol.CredentialOffer{authCode, ticket, foreign, newer}, conn.CredentialOffers)
}

func TestConnectionRoundTripsThroughJSON(t *testing.T) {
	_, privateKey, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)

	conn := NewConnection("test-client").
		WithToken(NewToken("access-token", "refresh-token", time.Now().Truncate(time.Second)))
	conn.AuthorizationDetails = []protocol.AuthorizationDetail{
		protocol.NewAuthorizationDetail("openid_credential", "oid4vc_natural_person_sd", []string{"oid4vc_natural_person_sd_0000"}),
	}
	conn.Keys = []jose.JSONWebKey{{Key: privateKey, KeyID: "es256#1", Algorithm: "ES256", Use: "sig"}}

	data, err := json.Marshal(conn)
	require.NoError(t, err)

	var decoded Connection
	require.NoError(t, json.Unmarshal(data, &decoded))
	require.Equal(t, conn.Token.AccessToken, decoded.Token.AccessToken)
	require.True(t, conn.Token.ExpiresAt.Equal(decoded.Token.ExpiresAt))
	require.Equal(t, conn.AuthorizationDetails, decoded.AuthorizationDetails)
	require.Len(t, decoded.Keys, 1)
	require.Equal(t, "es256#1", decoded.Keys[0].KeyID)
}

func TestTokenExpired(t *testing.T) {
	token := NewToken("access-token", "refresh-token", time.Now().Add(-time.Minute))
	require.True(t, token.Expired())

	token = NewToken("access-token", "refresh-token", time.Now().Add(time.Minute))
	require.False(t, token.Expired())
}

func TestLoadMergesPerAliasFiles(t *testing.T) {
	dir := t.TempDir()

	state := NewWalletState()
	state.DefaultIssuer = IssuerVault
	state.Issuers[IssuerVault] = NewIssuer(IssuerVault, "http://vault.test/v1/identity/oidc/provider/oid4vc")
	state.Issuers[IssuerKeycloak] = NewIssuer(IssuerKeycloak, "http://keycloak.test/realms/oid4vci")
	require.NoError(t, state.SaveWalletStateToDir(IssuerVault, dir))
	require.NoError(t, state.SaveWalletStateToDir(IssuerKeycloak, dir))

	merged, err := LoadWalletStateFromDir(dir)
	require.NoError(t, err)
	require.Equal(t, IssuerVault, merged.DefaultIssuer)
	require.Len(t, merged.Issuers, 2)
	require.Equal(t, IssuerVault, merged.Issuers[IssuerVault].Alias)
	require.Equal(t, IssuerKeycloak, merged.Issuers[IssuerKeycloak].Alias)
	require.True(t, merged.Issuers[IssuerVault].Default)
	require.False(t, merged.Issuers[IssuerKeycloak].Default)
}

func TestLoadNoFiles(t *testing.T) {
	dir := t.TempDir()

	state, err := LoadWalletStateFromDir(dir)
	require.NoError(t, err)
	require.Empty(t, state.Issuers)
}

func TestLoadRejectsUnknownType(t *testing.T) {
	for _, issuerType := range []string{"", "unknown"} {
		dir := t.TempDir()

		state := NewWalletState()
		state.Issuers[IssuerVault] = NewIssuer(issuerType, "http://vault.test")
		require.NoError(t, state.SaveWalletStateToDir(IssuerVault, dir))

		_, err := LoadWalletStateFromDir(dir)
		require.ErrorContains(t, err, "unknown type")
	}
}

func TestSaveIssuerOnlyWritesItsOwnFile(t *testing.T) {
	dir := t.TempDir()

	state := NewWalletState()
	state.Issuers[IssuerVault] = NewIssuer(IssuerVault, "http://vault.test")
	state.Issuers[IssuerKeycloak] = NewIssuer(IssuerKeycloak, "http://keycloak.test/realms/oid4vci")
	require.NoError(t, state.SaveWalletStateToDir(IssuerVault, dir))

	vaultOnly, err := LoadWalletStateFromDir(dir)
	require.NoError(t, err)
	require.Len(t, vaultOnly.Issuers, 1)
	require.Contains(t, vaultOnly.Issuers, IssuerVault)

	require.NoFileExists(t, filepath.Join(dir, "wallet.keycloak.json"))
}
