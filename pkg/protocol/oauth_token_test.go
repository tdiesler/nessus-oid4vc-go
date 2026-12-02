package protocol

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestParseRevocationRequest confirms a revocation request's form parses
// back into the request it was rendered from, minus its Endpoint, and
// that token_type_hint is omitted when unset.
func TestParseRevocationRequest(t *testing.T) {
	req := NewRevocationRequest("https://issuer.test/revoke", "client", "token")
	require.Equal(t, url.Values{"token": {"token"}, "client_id": {"client"}}, req.ToForm())

	req.WithTokenTypeHint("refresh_token")
	parsed := ParseRevocationRequest(req.ToForm())
	require.Equal(t, NewRevocationRequest("", "client", "token").WithTokenTypeHint("refresh_token"), parsed)
}

// TestParseTokenRequest confirms each grant's form parses back into the
// request it was rendered from, minus its Endpoint, and that a form
// without grant_type is rejected.
func TestParseTokenRequest(t *testing.T) {
	for _, req := range []*TokenRequest{
		NewAuthorizationCodeTokenRequest("", "client", "code", "http://localhost:8400/callback"),
		NewRefreshTokenRequest("", "client", "refresh"),
		NewPreAuthorizedCodeTokenRequest("", "", "pre-auth").WithTxCode("1234"),
	} {
		parsed, err := ParseTokenRequest(req.ToForm())
		require.NoError(t, err)
		require.Equal(t, req, parsed)
	}

	_, err := ParseTokenRequest(url.Values{"code": {"code"}})
	require.EqualError(t, err, "missing grant_type")
}

// TestTokenRequestToForm confirms each grant renders only its own
// parameters, omitting client_id for an anonymous request and when a
// client secret authenticates via Basic auth instead.
func TestTokenRequestToForm(t *testing.T) {
	require.Equal(t, url.Values{
		"grant_type":   {GrantTypeAuthorizationCode},
		"client_id":    {"client"},
		"code":         {"code"},
		"redirect_uri": {"http://localhost:8400/callback"},
	}, NewAuthorizationCodeTokenRequest("", "client", "code", "http://localhost:8400/callback").ToForm())

	require.Equal(t, url.Values{
		"grant_type":   {GrantTypeAuthorizationCode},
		"code":         {"code"},
		"redirect_uri": {"http://localhost:8400/callback"},
	}, NewAuthorizationCodeTokenRequest("", "client", "code", "http://localhost:8400/callback").WithClientSecret("secret").ToForm())

	require.Equal(t, url.Values{
		"grant_type":    {GrantTypeRefreshToken},
		"refresh_token": {"refresh"},
	}, NewRefreshTokenRequest("", "", "refresh").ToForm())

	require.Equal(t, url.Values{
		"grant_type":          {GrantTypePreAuthorizedCode},
		"client_id":           {"client"},
		"pre-authorized_code": {"pre-auth"},
	}, NewPreAuthorizedCodeTokenRequest("", "client", "pre-auth").ToForm())
}
