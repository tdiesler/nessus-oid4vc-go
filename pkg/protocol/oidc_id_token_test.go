package protocol

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestIdTokenClaims confirms IdTokenClaims marshal as one flat claim set,
// carrying preferred_username only when set.
func TestIdTokenClaims(t *testing.T) {
	idClaims := NewIdTokenClaims("https://issuer.test", "alice", "client", time.Minute)
	claims := marshalToMap(t, idClaims)
	require.Equal(t, "https://issuer.test", claims["iss"])
	require.Equal(t, "alice", claims["sub"])
	require.Equal(t, "client", claims["aud"])
	require.Contains(t, claims, "exp")
	require.NotContains(t, claims, "preferred_username")

	idClaims.PreferredUsername = "alice"
	require.Equal(t, "alice", marshalToMap(t, idClaims)["preferred_username"])
}
