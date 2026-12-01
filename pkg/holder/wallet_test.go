package holder

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestLoggedInUser confirms the logged-in user is taken from a UserInfo
// response's preferred_username: adopted without an expected user,
// accepted when it matches one, and rejected when it differs or is missing.
func TestLoggedInUser(t *testing.T) {
	claims := map[string]any{"sub": "7ede7911", "preferred_username": "max"}

	username, err := loggedInUser(claims, "")
	require.NoError(t, err)
	require.Equal(t, "max", username)

	username, err = loggedInUser(claims, "max")
	require.NoError(t, err)
	require.Equal(t, "max", username)

	_, err = loggedInUser(claims, "alice")
	require.ErrorContains(t, err, `issuer authenticated "max", not "alice"; no session stored`)

	_, err = loggedInUser(map[string]any{"sub": "7ede7911"}, "max")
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
