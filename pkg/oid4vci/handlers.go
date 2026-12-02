package oid4vci

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// NewMux builds this authorization server's HTTP route table: discovery,
// /authorize and /token (the Authorization Code, refresh_token, and
// pre-authorized_code grants),
// /userinfo, /revoke, the JWKS document /token's id_tokens verify
// against, and credential offer creation and resolution. This file holds every HTTP-specific concern (routes,
// request/response encoding), kept separate from CredentialIssuer's own
// protocol logic.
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

// loginFormTemplate renders a minimal userpass login form: client_id,
// redirect_uri, scope, state, and issuer_state are threaded through as
// hidden fields rather than
// server-side session state, since there's nothing sensitive in them that
// the holder's own user-agent didn't already supply in the GET request.
var loginFormTemplate = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html>
<body>
<form method="POST" action="/authorize">
<input type="hidden" name="client_id" value="{{.ClientId}}">
<input type="hidden" name="redirect_uri" value="{{.RedirectUri}}">
<input type="hidden" name="scope" value="{{.Scope}}">
<input type="hidden" name="state" value="{{.State}}">
<input type="hidden" name="issuer_state" value="{{.IssuerState}}">
<input name="username" placeholder="Username" autocomplete="username">
<input name="password" type="password" placeholder="Password" autocomplete="current-password">
<button type="submit">Login</button>
</form>
</body>
</html>
`))

type loginFormData struct {
	ClientId    string
	RedirectUri string
	Scope       string
	State       string
	IssuerState string
}

func handleAuthorizeForm(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authRequest := protocol.ParseAuthorizationRequest(r.URL.Query())
		if err := ci.ValidateAuthorizationRequest(authRequest.ClientId, authRequest.RedirectUri, authRequest.ResponseType); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		data := loginFormData{ClientId: authRequest.ClientId, RedirectUri: authRequest.RedirectUri, Scope: authRequest.Scope, State: authRequest.State, IssuerState: authRequest.IssuerState}
		_ = loginFormTemplate.Execute(w, data)
	}
}

func handleAuthorizeLogin(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// The login form re-posts the authorization request's parameters
		// alongside the user's credentials.
		authRequest := protocol.ParseAuthorizationRequest(r.Form)
		code, err := ci.CompleteLogin(authRequest.ClientId, authRequest.RedirectUri, authRequest.Scope, authRequest.IssuerState,
			r.FormValue("username"), r.FormValue("password"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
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
// OID4VCI — authenticated with the caller's bearer token. Only the "uri"
// response type is supported.
func handleCreateCredentialOffer(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, prefix) {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}

		offerRequest := protocol.ParseCreateCredentialOfferRequest(r.URL.Query())
		if offerRequest.Type != "" && offerRequest.Type != protocol.OfferResponseUri {
			http.Error(w, fmt.Sprintf("unsupported response type %q", offerRequest.Type), http.StatusBadRequest)
			return
		}

		offer, err := ci.CreateCredentialOffer(strings.TrimPrefix(auth, prefix), offerRequest.CredentialConfigurationId, offerRequest.TargetUser,
			offerRequest.PreAuthorized, offerRequest.TxCode)
		if errors.Is(err, errOfferNotPermitted) {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, offer)
	}
}

func handleCredential(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, prefix) {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}

		var req protocol.CredentialRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(req.Proofs.Jwt) != 1 {
			http.Error(w, "exactly one jwt proof is required", http.StatusBadRequest)
			return
		}

		credential, err := ci.IssueCredential(strings.TrimPrefix(auth, prefix), req.CredentialIdentifier, req.Proofs.Jwt[0])
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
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
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		req, err := protocol.ParseTokenRequest(r.Form)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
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
			err = fmt.Errorf("unsupported grant_type %q", req.GrantType)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		writeJSON(w, http.StatusOK, token)
	}
}

func handleUserInfo(ci *CredentialIssuer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, prefix) {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}

		claims, err := ci.UserInfo(strings.TrimPrefix(auth, prefix))
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}

		writeJSON(w, http.StatusOK, claims)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
