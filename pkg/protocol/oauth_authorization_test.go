package protocol

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAuthorizationErrorResponseToRedirectUrl confirms an error response
// redirects with error, error_description, and state, and no code.
func TestAuthorizationErrorResponseToRedirectUrl(t *testing.T) {
	errResp := NewErrorResponse(ErrorUnsupportedResponseType, "unsupported response_type %q", "token")
	redirectUrl, err := NewAuthorizationErrorResponse(errResp, "xyz").ToRedirectUrl("http://localhost:8400/callback")
	require.NoError(t, err)

	callback, err := url.Parse(redirectUrl)
	require.NoError(t, err)
	require.Equal(t, url.Values{
		"error":             {ErrorUnsupportedResponseType},
		"error_description": {`unsupported response_type "token"`},
		"state":             {"xyz"},
	}, callback.Query())
}

// TestAuthorizationRequestToRequestUrl confirms ToRequestUrl always renders
// client_id and response_type, and renders redirect_uri, scope, state,
// issuer_state, and authorization_details — as its JSON array — only when
// set.
func TestAuthorizationRequestToRequestUrl(t *testing.T) {
	minimal := NewAuthorizationRequest("https://issuer.test/authorize", "client")
	requestUrl, err := url.Parse(minimal.ToRequestUrl())
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(minimal.ToRequestUrl(), "https://issuer.test/authorize?"))
	require.Equal(t, url.Values{"client_id": {"client"}, "response_type": {"code"}}, requestUrl.Query())

	full := NewAuthorizationRequest("https://issuer.test/authorize", "client").
		WithRedirectUri("http://localhost:8400/callback").
		WithScope("natural_person openid profile").
		WithState("xyz").
		WithIssuerState("secret:offer").
		WithAuthorizationDetails(NewAuthorizationDetail(AuthorizationDetailTypeOpenIdCredential, "airline_ticket_sd", nil))
	requestUrl, err = url.Parse(full.ToRequestUrl())
	require.NoError(t, err)
	require.Equal(t, url.Values{
		"client_id":             {"client"},
		"response_type":         {"code"},
		"redirect_uri":          {"http://localhost:8400/callback"},
		"scope":                 {"natural_person openid profile"},
		"state":                 {"xyz"},
		"issuer_state":          {"secret:offer"},
		"authorization_details": {`[{"type":"openid_credential","credential_configuration_id":"airline_ticket_sd"}]`},
	}, requestUrl.Query())
}

// TestAuthorizationResponseErr confirms Err is nil on success, and carries
// the error code — with its description, when present — on failure.
func TestAuthorizationResponseErr(t *testing.T) {
	require.NoError(t, NewAuthorizationResponse("code", "").Err())

	resp := ParseAuthorizationResponse(url.Values{"error": {"access_denied"}})
	require.EqualError(t, resp.Err(), "access_denied")

	resp = ParseAuthorizationResponse(url.Values{"error": {"access_denied"}, "error_description": {"user cancelled"}})
	require.EqualError(t, resp.Err(), "access_denied: user cancelled")
	require.Equal(t, NewErrorResponse(ErrorAccessDenied, "user cancelled"), resp.Err())
}

// TestAuthorizationResponseToRedirectUrl confirms ToRedirectUrl adds the
// response's set parameters to the redirect_uri, keeping its existing
// query, and that ParseAuthorizationResponse reads them back.
func TestAuthorizationResponseToRedirectUrl(t *testing.T) {
	redirectUrl, err := NewAuthorizationResponse("abc", "xyz").ToRedirectUrl("http://localhost:8400/callback?keep=1")
	require.NoError(t, err)

	callback, err := url.Parse(redirectUrl)
	require.NoError(t, err)
	require.Equal(t, "/callback", callback.Path)
	require.Equal(t, url.Values{"keep": {"1"}, "code": {"abc"}, "state": {"xyz"}}, callback.Query())
	require.Equal(t, NewAuthorizationResponse("abc", "xyz"), ParseAuthorizationResponse(callback.Query()))

	_, err = NewAuthorizationResponse("abc", "").ToRedirectUrl("://bad")
	require.ErrorContains(t, err, "parse redirect_uri")
}

// TestParseAuthorizationRequest confirms an authorization request's
// parameters parse back into the request they were rendered from, minus
// its Endpoint.
func TestParseAuthorizationRequest(t *testing.T) {
	req := NewAuthorizationRequest("https://issuer.test/authorize", "client").
		WithRedirectUri("http://localhost:8400/callback").
		WithScope("openid").
		WithState("xyz").
		WithIssuerState("secret:offer")

	parsed := ParseAuthorizationRequest(req.ToValues())
	req.Endpoint = ""
	require.Equal(t, req, parsed)
}
