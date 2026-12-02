package holder

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// TestAddIssuer adds issuers to an empty wallet directory: the first
// becomes the default, a second doesn't unless asked to — then taking the
// default over — and an alias already configured, an unknown type, or a
// missing URL is refused.
func TestAddIssuer(t *testing.T) {
	dir := t.TempDir()

	vault := NewIssuer(IssuerVault, "http://vault.test")
	vault.DefaultClient = "vault-client"
	require.NoError(t, addIssuerToDir(dir, vault, false))

	state, err := LoadWalletStateFromDir(dir)
	require.NoError(t, err)
	require.Equal(t, IssuerVault, state.DefaultIssuer)
	require.Equal(t, "vault-client", state.Issuers[IssuerVault].DefaultClient)

	require.NoError(t, addIssuerToDir(dir, NewIssuer(IssuerKeycloak, "http://keycloak.test/realms/test"), false))
	state, err = LoadWalletStateFromDir(dir)
	require.NoError(t, err)
	require.Equal(t, IssuerVault, state.DefaultIssuer)

	require.NoError(t, addIssuerToDir(dir, NewIssuer(IssuerKeycloak, "http://other.test").WithAlias("other"), true))
	state, err = LoadWalletStateFromDir(dir)
	require.NoError(t, err)
	require.Equal(t, "other", state.DefaultIssuer)
	require.False(t, state.Issuers[IssuerVault].Default)

	require.NotNil(t, state.Issuers[IssuerKeycloak].Users, "an issuer saved without users loads with an empty Users map")

	require.ErrorContains(t, addIssuerToDir(dir, NewIssuer(IssuerVault, "http://vault.test"), false), "already configured")
	require.ErrorContains(t, addIssuerToDir(dir, NewIssuer("unknown", "http://x.test"), false), "unknown type")
	require.ErrorContains(t, addIssuerToDir(dir, NewIssuer(IssuerVault, "").WithAlias("nourl"), false), "issuer URL is required")
}

// TestLoggedInUser confirms the logged-in user is taken from an id_token's
// preferred_username: adopted without an expected user,
// accepted when it matches one, and rejected when it differs or is missing.
func TestLoggedInUser(t *testing.T) {
	claims := protocol.NewIdTokenClaims("https://issuer.test", "7ede7911", "client", time.Hour)
	claims.PreferredUsername = "max"

	username, err := loggedInUser(&claims, "")
	require.NoError(t, err)
	require.Equal(t, "max", username)

	username, err = loggedInUser(&claims, "max")
	require.NoError(t, err)
	require.Equal(t, "max", username)

	_, err = loggedInUser(&claims, "alice")
	require.ErrorContains(t, err, `issuer authenticated "max", not "alice"; no session stored`)

	claims.PreferredUsername = ""
	_, err = loggedInUser(&claims, "max")
	require.ErrorContains(t, err, "no preferred_username")
}

// TestLoginScope confirms "openid" and "profile" are appended to a login's
// scope where missing, without duplicating either.
func TestLoginScope(t *testing.T) {
	require.Equal(t, "openid profile", loginScope(""))
	require.Equal(t, "openid profile", loginScope("openid"))
	require.Equal(t, "profile openid", loginScope("profile"))
	require.Equal(t, "natural_person openid profile", loginScope("natural_person"))
	require.Equal(t, "openid natural_person profile", loginScope("openid  natural_person"))
}
