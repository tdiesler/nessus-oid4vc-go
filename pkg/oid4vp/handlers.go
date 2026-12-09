package oid4vp

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// VerifiedFunc is what the service embedding a Verifier does with a
// verified response's credentials, by credential query id: it returns the
// redirect_uri the wallet is sent to next, or "" for none.
type VerifiedFunc func(credentials map[string]*VerifiedCredential) (string, error)

// Functions -----------------------------------------------------------------------------------------------------------

// RegisterHandlers adds v's routes to mux: GET requestPath creates a fresh
// presentation request and redirects the wallet to it — the openid4vp://
// Authorization Request — and POST at v's response URI's path verifies the
// wallet's direct_post response, hands the verified credentials to
// onVerified, and answers with the redirect_uri it returns. Errors
// reported as a protocol.ErrorResponse are rendered as a JSON error
// response; any other error is an internal one, logged and reported as a
// 500 server_error without its details.
func RegisterHandlers(mux *http.ServeMux, requestPath string, v *Verifier, onVerified VerifiedFunc) error {
	responseUri, err := url.Parse(v.ResponseUri)
	if err != nil {
		return err
	}
	mux.HandleFunc("GET "+requestPath, handleRequest(v))
	mux.HandleFunc("POST "+responseUri.Path, handleResponse(v, onVerified))
	return nil
}

func handleRequest(v *Verifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		request, err := v.CreateRequest()
		if err != nil {
			writeError(w, err)
			return
		}
		requestUrl, err := request.Request.ToRequestUrl()
		if err != nil {
			writeError(w, err)
			return
		}
		http.Redirect(w, r, requestUrl, http.StatusFound)
	}
}

func handleResponse(v *Verifier, onVerified VerifiedFunc) http.HandlerFunc {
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

		credentials, err := v.HandleResponse(response)
		if err != nil {
			writeError(w, err)
			return
		}
		redirectUri, err := onVerified(credentials)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, protocol.NewDirectPostResponse(redirectUri))
	}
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
	case protocol.ErrorAccessDenied:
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
