package protocol

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAuthorizationRequestToRequestUrl confirms ToRequestUrl always renders
// client_id and response_type, and renders redirect_uri, scope, and
// issuer_state only when set.
func TestAuthorizationRequestToRequestUrl(t *testing.T) {
	minimal := NewAuthorizationRequest("https://issuer.test/authorize", "client")
	requestUrl, err := url.Parse(minimal.ToRequestUrl())
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(minimal.ToRequestUrl(), "https://issuer.test/authorize?"))
	require.Equal(t, url.Values{"client_id": {"client"}, "response_type": {"code"}}, requestUrl.Query())

	full := NewAuthorizationRequest("https://issuer.test/authorize", "client").
		WithRedirectUri("http://localhost:8400/callback").
		WithScope("natural_person openid profile").
		WithIssuerState("secret:offer")
	requestUrl, err = url.Parse(full.ToRequestUrl())
	require.NoError(t, err)
	require.Equal(t, url.Values{
		"client_id":     {"client"},
		"response_type": {"code"},
		"redirect_uri":  {"http://localhost:8400/callback"},
		"scope":         {"natural_person openid profile"},
		"issuer_state":  {"secret:offer"},
	}, requestUrl.Query())
}
