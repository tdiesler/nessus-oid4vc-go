package vault

import (
	"testing"
	"time"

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

// TestKeyValueDataAccess reads Alice's own natural_person claims from Vault
// KV v2 (secret/data/subjects/alice/natural_person), authenticated as her
// own login token per the kv-mapper-self policy — as opposed to
// TestEntityDataAccess's Identity-system data.
func TestKeyValueDataAccess(t *testing.T) {

	tokAlice, err := UserpassLogin(co.UserAlice, co.UserPassword)
	require.NoError(t, err)

	// Read Alice's KV claims, authenticated as her own token.
	claims, err := NewKeyValueAccessor().ReadKeyValueClaims(tokAlice, "subjects/"+co.UserAlice+"/natural_person")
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

// TestPreAuthorizedClaimsWrapping has max wrap a claims snapshot with his
// own token, and unwraps the resulting pre-authorized code: it yields the
// claims and no token, and only once.
func TestPreAuthorizedClaimsWrapping(t *testing.T) {
	authorization := NewAuthorizationAccessor()

	maxToken, err := UserpassLogin(co.UserMax, co.UserPassword)
	require.NoError(t, err)
	code, err := authorization.WrapPreAuthorizedClaims(maxToken, map[string]any{"seat": "12A", "gate": "B7"}, time.Minute)
	require.NoError(t, err)

	token, claims, err := authorization.UnwrapPreAuthorizedCode(code)
	require.NoError(t, err)
	require.Nil(t, token)
	require.Equal(t, map[string]any{"seat": "12A", "gate": "B7"}, claims)

	_, _, err = authorization.UnwrapPreAuthorizedCode(code)
	require.Error(t, err)
}

// TestPreAuthorizedCodeMinting has max, who holds preauth-code-create but
// no access to alice's claims, mint a pre-authorized code for alice's
// natural_person kv record: its unwrapped token reads that record and
// nothing else — not her entity — and the code unwraps once. The
// preauth-code role refuses policies other than the claims mapper ones.
func TestPreAuthorizedCodeMinting(t *testing.T) {
	authorization := NewAuthorizationAccessor()
	kv := NewKeyValueAccessor()
	alicePath := "subjects/" + co.UserAlice + "/natural_person"

	maxToken, err := UserpassLogin(co.UserMax, co.UserPassword)
	require.NoError(t, err)
	_, err = kv.ReadKeyValueClaims(maxToken, alicePath)
	require.Error(t, err)

	code, err := authorization.MintPreAuthorizedCode(maxToken, "kv-mapper-alice-natural_person", time.Minute)
	require.NoError(t, err)
	minted, _, err := authorization.UnwrapPreAuthorizedCode(code)
	require.NoError(t, err)
	claims, err := kv.ReadKeyValueClaims(minted, alicePath)
	require.NoError(t, err)
	require.Equal(t, "Alice", claims["firstName"])
	_, err = NewEntityAccessor().Entity(minted, co.UserAlice)
	require.Error(t, err)
	_, _, err = authorization.UnwrapPreAuthorizedCode(code)
	require.Error(t, err)

	_, err = authorization.MintPreAuthorizedCode(maxToken, "credential-offer-create", time.Minute)
	require.Error(t, err)
}
