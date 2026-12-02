package oid4vci

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// TestBearerTokenMissing confirms a request without a Bearer token gets a
// 401 with a bare Bearer challenge, carrying no error code.
func TestBearerTokenMissing(t *testing.T) {
	rec := httptest.NewRecorder()
	_, ok := bearerToken(rec, httptest.NewRequest(http.MethodGet, "/userinfo", nil))
	require.False(t, ok)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, "Bearer", rec.Header().Get("WWW-Authenticate"))
}

// TestWriteBearerError confirms each error's status, JSON body, and —
// for RFC 6750's own codes only — WWW-Authenticate challenge, with quotes
// in the description made safe; an internal error becomes a 500
// server_error without its details.
func TestWriteBearerError(t *testing.T) {
	for _, tc := range []struct {
		err       error
		status    int
		code      string
		challenge string
	}{
		{protocol.NewErrorResponse(protocol.ErrorInvalidToken, "invalid or expired access token"), http.StatusUnauthorized, protocol.ErrorInvalidToken,
			`Bearer error="invalid_token", error_description="invalid or expired access token"`},
		{protocol.NewErrorResponse(protocol.ErrorInsufficientScope, "not permitted for %q", "alice"), http.StatusForbidden, protocol.ErrorInsufficientScope,
			`Bearer error="insufficient_scope", error_description="not permitted for 'alice'"`},
		{protocol.NewErrorResponse(protocol.ErrorInvalidProof, "key proof: missing embedded jwk"), http.StatusBadRequest, protocol.ErrorInvalidProof, ""},
		{errors.New("vault unreachable"), http.StatusInternalServerError, protocol.ErrorServerError, ""},
	} {
		rec := httptest.NewRecorder()
		writeBearerError(rec, tc.err)
		require.Equal(t, tc.status, rec.Code, tc.code)
		require.Equal(t, tc.challenge, rec.Header().Get("WWW-Authenticate"), tc.code)
		require.Equal(t, tc.code, decodeErrorResponse(t, rec).Code)
	}

	rec := httptest.NewRecorder()
	writeBearerError(rec, errors.New("vault unreachable"))
	require.NotContains(t, rec.Body.String(), "vault unreachable")
}

// TestWriteTokenError confirms token errors are JSON 400s — including
// invalid_client, for these public clients — and an internal error a 500
// server_error.
func TestWriteTokenError(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{protocol.NewErrorResponse(protocol.ErrorInvalidGrant, "invalid tx_code"), http.StatusBadRequest, protocol.ErrorInvalidGrant},
		{protocol.NewErrorResponse(protocol.ErrorInvalidClient, "unknown client %q", "x"), http.StatusBadRequest, protocol.ErrorInvalidClient},
		{errors.New("sign id_token: boom"), http.StatusInternalServerError, protocol.ErrorServerError},
	} {
		rec := httptest.NewRecorder()
		writeTokenError(rec, tc.err)
		require.Equal(t, tc.status, rec.Code, tc.code)
		require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
		require.Equal(t, tc.code, decodeErrorResponse(t, rec).Code)
	}
}

// Private -------------------------------------------------------------------------------------------------------------

// decodeErrorResponse decodes rec's body as a protocol.ErrorResponse.
func decodeErrorResponse(t *testing.T, rec *httptest.ResponseRecorder) protocol.ErrorResponse {
	t.Helper()

	var errResp protocol.ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	return errResp
}
