package protocol

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestKeyProofClaims confirms KeyProofClaims marshal as one flat claim set
// — iss, aud, iat, and nonce — omitting iss for an anonymous session.
func TestKeyProofClaims(t *testing.T) {
	claims := marshalToMap(t, NewKeyProofClaims("client", "https://issuer.test", "n-0S6_WzA2Mj"))
	require.Equal(t, "client", claims["iss"])
	require.Equal(t, "https://issuer.test", claims["aud"])
	require.Equal(t, "n-0S6_WzA2Mj", claims["nonce"])
	require.Contains(t, claims, "iat")

	anonymous := marshalToMap(t, NewKeyProofClaims("", "https://issuer.test", "n-0S6_WzA2Mj"))
	require.NotContains(t, anonymous, "iss")
}

// Private -------------------------------------------------------------------------------------------------------------

// marshalToMap JSON-marshals v and decodes it back as a generic map.
func marshalToMap(t *testing.T, v any) map[string]any {
	t.Helper()

	data, err := json.Marshal(v)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(data, &m))
	return m
}
