package protocol

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestParsePresentationRequest checks a PresentationRequest round-trips
// through its openid4vp:// URI, and that parsing rejects an unsupported
// scheme, response_type, or response_mode, a missing nonce, a client_id
// not naming the response_uri, and an invalid DCQL query.
func TestParsePresentationRequest(t *testing.T) {
	query := NewDcqlQuery(NewCredentialQuery("passport", FormatDcSdJwt).WithVctValues("NaturalPerson"))
	req := NewPresentationRequest("https://verifier.test/oid4vp/response", "n-1", "s-1", query)
	require.Equal(t, "redirect_uri:https://verifier.test/oid4vp/response", req.ClientId)

	requestUrl, err := req.ToRequestUrl()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(requestUrl, "openid4vp://?"))
	parsed, err := ParsePresentationRequest(requestUrl)
	require.NoError(t, err)
	require.Equal(t, req, parsed)

	tamper := func(name, value string) string {
		u, err := url.Parse(requestUrl)
		require.NoError(t, err)
		q := u.Query()
		if value == "" {
			q.Del(name)
		} else {
			q.Set(name, value)
		}
		u.RawQuery = q.Encode()
		return u.String()
	}
	for _, c := range []struct {
		requestUrl string
		wantError  string
	}{
		{requestUrl: strings.Replace(requestUrl, "openid4vp:", "https:", 1), wantError: `unsupported scheme "https"`},
		{requestUrl: tamper("response_type", "code"), wantError: `unsupported response_type "code"`},
		{requestUrl: tamper("response_mode", "fragment"), wantError: `unsupported response_mode "fragment"`},
		{requestUrl: tamper("nonce", ""), wantError: "nonce is required"},
		{requestUrl: tamper("client_id", "x509_san_dns:verifier.test"), wantError: `unsupported client_id`},
		{requestUrl: tamper("client_id", "redirect_uri:https://other.test/cb"), wantError: "client_id doesn't name response_uri"},
		{requestUrl: tamper("dcql_query", `{"credentials": []}`), wantError: "credentials must not be empty"},
	} {
		_, err := ParsePresentationRequest(c.requestUrl)
		require.ErrorContains(t, err, c.wantError)
	}
}

// TestParsePresentationResponse checks a PresentationResponse round-trips
// through its direct_post form parameters, and that a missing or malformed
// vp_token is rejected.
func TestParsePresentationResponse(t *testing.T) {
	resp := NewPresentationResponse(map[string][]string{"passport": {"eyJ...~"}}, "s-1")
	values, err := resp.ToValues()
	require.NoError(t, err)
	require.Equal(t, `{"passport":["eyJ...~"]}`, values.Get("vp_token"))

	parsed, err := ParsePresentationResponse(values)
	require.NoError(t, err)
	require.Equal(t, resp, parsed)

	_, err = ParsePresentationResponse(url.Values{"state": {"s-1"}})
	require.ErrorContains(t, err, "vp_token is required")
	_, err = ParsePresentationResponse(url.Values{"vp_token": {"not-json"}})
	require.ErrorContains(t, err, "decode vp_token")
}
