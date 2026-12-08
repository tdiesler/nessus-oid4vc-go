package oid4vp

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// Functions -----------------------------------------------------------------------------------------------------------

// RegisterHandlers adds v's routes to mux: presentation request creation
// and result retrieval for authenticated requesting parties, and the
// direct_post response endpoint wallets answer requests at. Errors v
// reports as a protocol.ErrorResponse are rendered as a JSON error
// response; any other error is an internal one, logged and reported as a
// 500 server_error without its details.
func RegisterHandlers(mux *http.ServeMux, v *Verifier) {
	mux.HandleFunc("POST /oid4vp/requests", handleCreateRequest(v))
	mux.HandleFunc("GET /oid4vp/requests/{id}", handleResult(v))
	mux.HandleFunc("POST /oid4vp/response", handleResponse(v))
}

func handleCreateRequest(v *Verifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		accessToken, ok := bearerToken(w, r)
		if !ok {
			return
		}
		var body protocol.CreatePresentationRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.DcqlQuery == nil {
			writeError(w, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "a label and dcql_query are required"))
			return
		}

		request, err := v.CreateRequest(accessToken, body.Label, body.DcqlQuery)
		if err != nil {
			writeError(w, err)
			return
		}
		requestUri, err := request.Request.ToRequestUrl()
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, protocol.NewPresentationRequestCreated(request.Id, requestUri))
	}
}

func handleResponse(v *Verifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			writeError(w, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "%v", err))
			return
		}
		response, err := protocol.ParsePresentationResponse(r.PostForm)
		if err != nil {
			writeError(w, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "%v", err))
			return
		}
		if err := v.HandleResponse(response); err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{})
	}
}

func handleResult(v *Verifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		accessToken, ok := bearerToken(w, r)
		if !ok {
			return
		}
		result, err := v.Result(accessToken, r.PathValue("id"))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

// bearerToken extracts r's Bearer access token (RFC 6750 §2.1), or
// responds 401 and reports false when it has none.
func bearerToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, prefix) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		return "", false
	}
	return strings.TrimPrefix(auth, prefix), true
}

// writeError renders err as a JSON error response: a
// protocol.ErrorResponse with the status its code maps to, any other error
// as a logged 500 server_error.
func writeError(w http.ResponseWriter, err error) {
	var errResp *protocol.ErrorResponse
	if !errors.As(err, &errResp) {
		co.ErrorE(err)
		errResp = protocol.NewErrorResponse(protocol.ErrorServerError, "internal server error")
	}

	status := http.StatusBadRequest
	switch errResp.Code {
	case protocol.ErrorInvalidToken:
		status = http.StatusUnauthorized
	case protocol.ErrorInsufficientScope:
		status = http.StatusForbidden
	case protocol.ErrorServerError:
		status = http.StatusInternalServerError
	}
	writeJSON(w, status, errResp)
}

// writeJSON writes v as a JSON response with status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
