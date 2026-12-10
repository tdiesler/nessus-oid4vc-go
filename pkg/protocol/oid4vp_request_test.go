package protocol

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestParsePresentationRequestObject checks a PresentationRequest
// round-trips through its Request Object claims, and that parsing rejects
// an unsupported aud, response_type, response_mode, or client_id, a
// missing response_uri or nonce, and an invalid DCQL query.
func TestParsePresentationRequestObject(t *testing.T) {
	query := NewDcqlQuery(NewCredentialQuery("passport", FormatDcSdJwt).WithVctValues("NaturalPerson"))
	req := NewPresentationRequest("x509_hash:abc", "https://verifier.test/oid4vp/response", "n-1", "s-1", query)
	payload, err := json.Marshal(req)
	require.NoError(t, err)
	parsed, err := ParsePresentationRequestObject(payload)
	require.NoError(t, err)
	require.Equal(t, req, parsed)

	tamper := func(name string, value any) []byte {
		var claims map[string]any
		require.NoError(t, json.Unmarshal(payload, &claims))
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
		data, err := json.Marshal(claims)
		require.NoError(t, err)
		return data
	}
	for _, c := range []struct {
		payload   []byte
		wantError string
	}{
		{payload: tamper("aud", "https://wallet.test"), wantError: `unsupported aud "https://wallet.test"`},
		{payload: tamper("response_type", "code"), wantError: `unsupported response_type "code"`},
		{payload: tamper("response_mode", "fragment"), wantError: `unsupported response_mode "fragment"`},
		{payload: tamper("response_uri", nil), wantError: "response_uri is required"},
		{payload: tamper("nonce", nil), wantError: "nonce is required"},
		{payload: tamper("client_id", "redirect_uri:https://verifier.test/oid4vp/response"), wantError: "unsupported client_id"},
		{payload: tamper("dcql_query", nil), wantError: "dcql_query is required"},
		{payload: tamper("dcql_query", map[string]any{"credentials": []any{}}), wantError: "credentials must not be empty"},
	} {
		_, err := ParsePresentationRequestObject(c.payload)
		require.ErrorContains(t, err, c.wantError)
	}
}

// TestParsePresentationRequestUrl checks a request URL round-trips its
// client_id and Request Object, and that parsing rejects an unsupported
// scheme and a missing client_id or request.
func TestParsePresentationRequestUrl(t *testing.T) {
	req := NewPresentationRequest("x509_hash:abc", "https://verifier.test/oid4vp/response", "n-1", "s-1", nil)
	requestUrl := req.ToRequestUrl("header.payload.signature")
	require.True(t, strings.HasPrefix(requestUrl, "openid4vp://?"))
	clientId, requestObject, err := ParsePresentationRequestUrl(requestUrl)
	require.NoError(t, err)
	require.Equal(t, "x509_hash:abc", clientId)
	require.Equal(t, "header.payload.signature", requestObject)

	for _, c := range []struct {
		requestUrl string
		wantError  string
	}{
		{requestUrl: strings.Replace(requestUrl, "openid4vp:", "https:", 1), wantError: `unsupported scheme "https"`},
		{requestUrl: "openid4vp://?request=header.payload.signature", wantError: "client_id and request are required"},
		{requestUrl: "openid4vp://?client_id=x509_hash:abc", wantError: "client_id and request are required"},
	} {
		_, _, err := ParsePresentationRequestUrl(c.requestUrl)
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
