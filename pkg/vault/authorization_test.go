package vault

import (
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
)

// TestNativeAuthorization logs in as Alice via Vault's
// native userpass auth method.
func TestNativeAuthorization(t *testing.T) {

	tokAlice, err := UserpassLogin(co.UserAlice, co.UserPassword)
	require.NoError(t, err)
	require.NotEmpty(t, tokAlice.Token)
}

// TestEntityDataAccess reads Alice's own Identity entity properties
// (identity/entity/name/alice), authenticated as her own login token per
// Vault's built-in self-read grant — Vault's Identity-system data, as
// opposed to TestKeyValueDataAccess's KV-sourced claims.
func TestEntityDataAccess(t *testing.T) {

	tokAlice, err := UserpassLogin(co.UserAlice, co.UserPassword)
	require.NoError(t, err)

	// Read Alice's entity properties, authenticated as her own token.
	entity, err := NewEntityAccessor().Entity(tokAlice, co.UserAlice)
	require.NoError(t, err)
	require.Equal(t, co.UserAlice, entity.Name)
	require.Equal(t, "Alice", entity.Metadata["firstName"])
	require.Equal(t, "Wonderland", entity.Metadata["familyName"])
	require.Equal(t, "alice@email.com", entity.Metadata["email"])
}

// TestKeyValueDataAccess reads Alice's own claims from Vault KV v2
// (secret/data/subjects/alice), authenticated as her own login token per
// the subject-self policy — the generic KV path ReadSubjectsKeyValueClaims
// wraps, as opposed to TestEntityDataAccess's Identity-system data.
func TestKeyValueDataAccess(t *testing.T) {

	tokAlice, err := UserpassLogin(co.UserAlice, co.UserPassword)
	require.NoError(t, err)

	// Read Alice's KV claims, authenticated as her own token.
	claims, err := NewKeyValueAccessor().ReadSubjectsKeyValueClaims(tokAlice, co.UserAlice)
	require.NoError(t, err)
	require.Equal(t, "Alice", claims["firstName"])
	require.Equal(t, "Wonderland", claims["familyName"])
	require.Equal(t, "alice@email.com", claims["email"])
}

// TestOfferPermission confirms the offer-creation permission is a Vault ACL
// decision on OfferPermissionPath: max, the offer issuer, holds "create"
// on it for alice's credentials; alice, a holder, holds nothing there.
func TestOfferPermission(t *testing.T) {
	path := OfferPermissionPath(co.UserAlice, "natural_person_sd")
	authorization := NewAuthorizationAccessor()

	maxToken, err := UserpassLogin(co.UserMax, co.UserPassword)
	require.NoError(t, err)
	capabilities, err := authorization.Capabilities(maxToken, path)
	require.NoError(t, err)
	require.Contains(t, capabilities, "create")

	aliceToken, err := UserpassLogin(co.UserAlice, co.UserPassword)
	require.NoError(t, err)
	capabilities, err = authorization.Capabilities(aliceToken, path)
	require.NoError(t, err)
	require.NotContains(t, capabilities, "create")
}
