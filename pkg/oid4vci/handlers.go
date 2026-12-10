package oid4vci

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// NewMux builds this authorization server's HTTP route table: discovery,
// /authorize and /token (the Authorization Code, refresh_token, and
// pre-authorized_code grants),
// /userinfo, /revoke, the JWKS document /token's id_tokens verify
// against, and credential offer creation and resolution. This file holds every HTTP-specific concern (routes,
// request/response encoding), kept separate from CredentialIssuer's own
// protocol logic. Errors the protocol logic reports as a
// protocol.ErrorResponse are rendered in the form each endpoint's spec
// requires; any other error is an internal one, logged and reported as a
// 500 server_error without its details.
func NewMux(ci *CredentialIssuer) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", handleDiscovery(ci))
	mux.HandleFunc("GET /.well-known/openid-credential-issuer", handleCredentialIssuerMetadata(ci))
	mux.HandleFunc("GET /authorize", handleAuthorizeForm(ci))
	mux.HandleFunc("POST /authorize", handleAuthorizeLogin(ci))
	mux.HandleFunc("POST /token", handleToken(ci))
	mux.HandleFunc("POST /nonce", handleNonce(ci))
	mux.HandleFunc("POST /credential", handleCredential(ci))
	mux.HandleFunc("GET /credential-offer/{nonce}", handleCredentialOffer(ci))
	mux.HandleFunc("GET /protocol/oid4vc/create-credential-offer", handleCreateCredentialOffer(ci))
	mux.HandleFunc("POST /revoke", handleRevoke(ci))
	mux.HandleFunc("GET /userinfo", handleUserInfo(ci))
	mux.HandleFunc("GET /jwks.json", handleJWKS(ci))
	return mux
}

// Functions ---------------------------------------------------------------------------------------------------------

// loginFormHtml is the userpass login form's template source, styled after
// Vault's own UI.
//
//go:embed login.html
var loginFormHtml string

// loginFormTemplate renders the userpass login form: client_id,
// redirect_uri, scope, state, and issuer_state are threaded through as
// hidden fields rather than server-side session state, since there's
// nothing sensitive in them that the holder's own user-agent didn't
// already supply in the GET request. A rejected login renders the form
// again, with its error above it.
var loginFormTemplate = template.Must(template.New("login").Parse(loginFormHtml))

type loginFormData struct {
	ClientId    string
	RedirectUri string
	Scope       string
	State       string
	IssuerState string
	Error       string
}

// handleAuthorizeForm serves the authorization endpoint's login form. An
// unregistered client_id/redirect_uri is reported directly; once they're
// valid, errors are redirected to redirect_uri (RFC 6749 §4.1.2.1).
func handleAuthorizeForm(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authRequest := protocol.ParseAuthorizationRequest(r.URL.Query())
		if err := ci.ValidateRedirectUri(authRequest.ClientId, authRequest.RedirectUri); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := ci.ValidateAuthorizationRequest(authRequest.ClientId, authRequest.RedirectUri, authRequest.ResponseType); err != nil {
			redirectAuthorizationError(w, r, authRequest, err)
			return
		}

		data := loginFormData{ClientId: authRequest.ClientId, RedirectUri: authRequest.RedirectUri, Scope: authRequest.Scope, State: authRequest.State, IssuerState: authRequest.IssuerState}
		writeLoginForm(w, http.StatusOK, data)
	}
}

// handleAuthorizeLogin completes the login the form submits, redirecting
// to redirect_uri with the authorization code — or, once
// client_id/redirect_uri are valid, with the error (RFC 6749 §4.1.2.1). A
// rejected username/password renders the form again instead, so the user
// can retry.
func handleAuthorizeLogin(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// The login form re-posts the authorization request's parameters
		// alongside the user's credentials.
		authRequest := protocol.ParseAuthorizationRequest(r.Form)
		if err := ci.ValidateRedirectUri(authRequest.ClientId, authRequest.RedirectUri); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Log in, and mint the authorization code
		code, err := ci.CompleteLogin(authRequest.ClientId, authRequest.RedirectUri, authRequest.Scope, authRequest.IssuerState,
			r.FormValue("username"), r.FormValue("password"))
		if errors.Is(err, errLoginFailed) {
			data := loginFormData{ClientId: authRequest.ClientId, RedirectUri: authRequest.RedirectUri, Scope: authRequest.Scope, State: authRequest.State, IssuerState: authRequest.IssuerState,
				Error: "Invalid username or password."}
			writeLoginForm(w, http.StatusUnauthorized, data)
			return
		}
		if err != nil {
			redirectAuthorizationError(w, r, authRequest, err)
			return
		}

		callback, err := protocol.NewAuthorizationResponse(code, authRequest.State).ToRedirectUrl(authRequest.RedirectUri)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, callback, http.StatusFound)
	}
}

// handleCreateCredentialOffer serves offer creation in the shape of
// Keycloak's create-credential-offer endpoint — an admin API, not part of
// OID4VCI — authenticated with the caller's own Vault token in the
// X-Vault-Token header when present, or otherwise their bearer token.
// Like Keycloak's, it answers with the offer's CredentialOfferURI as JSON
// for the "uri" response type, the default; for "uri_qr" with a QR code of
// the offer link added as a base64 PNG data URI; and for "qr" with just
// that PNG. The QR code is rendered at the smaller of the requested width
// and height.
func handleCreateCredentialOffer(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vaultToken := r.Header.Get(co.VaultTokenHeader)
		var accessToken string
		if vaultToken == "" {
			var ok bool
			if accessToken, ok = bearerToken(w, r); !ok {
				return
			}
		}

		offerRequest := protocol.ParseCreateCredentialOfferRequest(r.URL.Query())
		if err := validateOfferResponse(offerRequest); err != nil {
			writeBearerError(w, err)
			return
		}

		var offer *protocol.CredentialOfferURI
		var err error
		if vaultToken != "" {
			offer, err = ci.CreateCredentialOfferWithVaultToken(vaultToken, offerRequest.CredentialConfigurationId, offerRequest.TargetUser,
				offerRequest.PreAuthorized, offerRequest.TxCode)
		} else {
			offer, err = ci.CreateCredentialOffer(accessToken, offerRequest.CredentialConfigurationId, offerRequest.TargetUser,
				offerRequest.PreAuthorized, offerRequest.TxCode)
		}
		if err != nil {
			writeBearerError(w, err)
			return
		}

		// Shape the response
		if offerRequest.Type == protocol.OfferResponseUriQr || offerRequest.Type == protocol.OfferResponseQr {
			png, err := offerQrPng(offer.OfferLink(), min(offerRequest.Width, offerRequest.Height))
			if err != nil {
				writeBearerError(w, err)
				return
			}
			if offerRequest.Type == protocol.OfferResponseQr {
				w.Header().Set("Content-Type", "image/png")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(png)
				return
			}
			offer.QrCode = "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
		}
		writeJSON(w, http.StatusOK, offer)
	}
}

func handleCredential(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		accessToken, ok := bearerToken(w, r)
		if !ok {
			return
		}

		var req protocol.CredentialRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeBearerError(w, protocol.NewErrorResponse(protocol.ErrorInvalidCredentialRequest, "decode credential request: %v", err))
			return
		}
		if req.CredentialIdentifier == "" {
			writeBearerError(w, protocol.NewErrorResponse(protocol.ErrorInvalidCredentialRequest, "credential_identifier is required"))
			return
		}
		if len(req.Proofs.Jwt) != 1 {
			writeBearerError(w, protocol.NewErrorResponse(protocol.ErrorInvalidProof, "exactly one jwt proof is required"))
			return
		}

		credential, err := ci.IssueCredential(accessToken, req.CredentialIdentifier, req.Proofs.Jwt[0])
		if err != nil {
			writeBearerError(w, err)
			return
		}

		writeJSON(w, http.StatusOK, protocol.NewCredentialResponse(credential))
	}
}

func handleCredentialIssuerMetadata(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, credentialIssuerMetadata(ci.Issuer, ci.cfg))
	}
}

// handleCredentialOffer serves the Credential Offer a credential_offer_uri
// references (OID4VCI §4.1.3): an unauthenticated GET.
func handleCredentialOffer(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		offer, err := ci.ResolveCredentialOffer(r.PathValue("nonce"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, offer)
	}
}

func handleDiscovery(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, authorizationServerMetadata(ci.Issuer, ci.cfg))
	}
}

func handleJWKS(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ci.signer.JWKS())
	}
}

func handleNonce(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nonce, err := ci.IssueNonce()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, protocol.NewNonceResponse(nonce))
	}
}

// handleRevoke implements RFC 7009 token revocation: always a 200,
// whether or not token was valid/known, to avoid leaking which tokens are
// live.
func handleRevoke(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = ci.Logout(protocol.ParseRevocationRequest(r.Form).Token)
		w.WriteHeader(http.StatusOK)
	}
}

func handleToken(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			writeTokenError(w, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "%v", err))
			return
		}

		req, err := protocol.ParseTokenRequest(r.Form)
		if err != nil {
			writeTokenError(w, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "%v", err))
			return
		}

		var token *protocol.TokenResponse
		switch req.GrantType {
		case protocol.GrantTypeAuthorizationCode:
			token, err = ci.ExchangeCode(req.Code, req.ClientId, req.RedirectUri)
		case protocol.GrantTypeRefreshToken:
			token, err = ci.RefreshAccessToken(req.RefreshToken, req.ClientId)
		case protocol.GrantTypePreAuthorizedCode:
			token, err = ci.ExchangePreAuthorizedCode(req.PreAuthorizedCode, req.TxCode, req.ClientId)
		default:
			err = protocol.NewErrorResponse(protocol.ErrorUnsupportedGrantType, "unsupported grant_type %q", req.GrantType)
		}
		if err != nil {
			writeTokenError(w, err)
			return
		}

		writeJSON(w, http.StatusOK, token)
	}
}

func handleUserInfo(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		accessToken, ok := bearerToken(w, r)
		if !ok {
			return
		}

		claims, err := ci.UserInfo(accessToken)
		if err != nil {
			writeBearerError(w, err)
			return
		}

		writeJSON(w, http.StatusOK, claims)
	}
}

// bearerToken returns r's Bearer access token (RFC 6750 §2.1). Without
// one, it answers 401 with a bare Bearer challenge — no error code, since
// the request carried no authentication at all (RFC 6750 §3.1) — and
// reports false.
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

// challengeValue makes description safe as a WWW-Authenticate quoted
// error_description, which excludes '"' and '\\' (RFC 6750 §3).
func challengeValue(description string) string {
	return strings.NewReplacer(`"`, "'", `\\`, "").Replace(description)
}

// errorResponseOf returns the protocol.ErrorResponse err carries, or —
// for an internal error, which it logs — a server_error without err's
// details.
func errorResponseOf(err error) *protocol.ErrorResponse {
	var errResp *protocol.ErrorResponse
	if errors.As(err, &errResp) {
		return errResp
	}
	co.ErrorE(err)
	return protocol.NewErrorResponse(protocol.ErrorServerError, "internal server error")
}

// redirectAuthorizationError redirects to authRequest's redirect_uri with
// err as an authorization error response, echoing its state (RFC 6749
// §4.1.2.1). Only call this once client_id/redirect_uri are validated.
func redirectAuthorizationError(w http.ResponseWriter, r *http.Request, authRequest *protocol.AuthorizationRequest, err error) {
	callback, err := protocol.NewAuthorizationErrorResponse(errorResponseOf(err), authRequest.State).ToRedirectUrl(authRequest.RedirectUri)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, callback, http.StatusFound)
}

// writeBearerError answers a request to a Bearer-protected endpoint with
// err as a JSON error response. RFC 6750's own codes also get their status
// and a WWW-Authenticate challenge (RFC 6750 §3, §3.1); other codes — e.g.
// OID4VCI's Credential Endpoint errors (OID4VCI §8.3.1) — are a 400, and a
// server_error a 500.
func writeBearerError(w http.ResponseWriter, err error) {
	errResp := errorResponseOf(err)

	status := http.StatusBadRequest
	switch errResp.Code {
	case protocol.ErrorInvalidToken:
		status = http.StatusUnauthorized
	case protocol.ErrorInsufficientScope:
		status = http.StatusForbidden
	case protocol.ErrorServerError:
		status = http.StatusInternalServerError
	}

	switch errResp.Code {
	case protocol.ErrorInvalidRequest, protocol.ErrorInvalidToken, protocol.ErrorInsufficientScope:
		challenge := fmt.Sprintf(`Bearer error="%s"`, errResp.Code)
		if errResp.Description != "" {
			challenge += fmt.Sprintf(`, error_description="%s"`, challengeValue(errResp.Description))
		}
		w.Header().Set("WWW-Authenticate", challenge)
	}

	writeJSON(w, status, errResp)
}

// writeJSON answers with v as a JSON body and status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeLoginForm renders the login form for data with status.
func writeLoginForm(w http.ResponseWriter, status int, data loginFormData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = loginFormTemplate.Execute(w, data)
}

// writeTokenError answers a token request with err as a JSON error
// response (RFC 6749 §5.2): a 400, or a 500 for a server_error. Clients
// here are public, authenticating with no scheme a 401's WWW-Authenticate
// could name, so invalid_client is a 400 too.
func writeTokenError(w http.ResponseWriter, err error) {
	errResp := errorResponseOf(err)

	status := http.StatusBadRequest
	if errResp.Code == protocol.ErrorServerError {
		status = http.StatusInternalServerError
	}
	writeJSON(w, status, errResp)
}
