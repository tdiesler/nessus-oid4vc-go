package protocol

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// OpenID4VP 1.0 request and response values this project uses.
const (

	// ClientIdPrefixRedirectUri is the Client Identifier Prefix whose
	// remainder is the Verifier's response_uri, for unsigned requests
	// (OpenID4VP 1.0 §5.9.3).
	ClientIdPrefixRedirectUri = "redirect_uri:"

	// KeyBindingJwtType is the typ header of an SD-JWT Key Binding JWT
	// (IETF SD-JWT, Key Binding JWT).
	KeyBindingJwtType = "kb+jwt"

	// PresentationRequestScheme is the URI scheme of an Authorization
	// Request a Wallet is invoked with (OpenID4VP 1.0).
	PresentationRequestScheme = "openid4vp"

	// ResponseModeDirectPost has the Wallet POST its response to the
	// response_uri (OpenID4VP 1.0 §8.2).
	ResponseModeDirectPost = "direct_post"

	// ResponseTypeVpToken requests a VP Token (OpenID4VP 1.0 §5.6).
	ResponseTypeVpToken = "vp_token"
)

// PresentationRequest =================================================================================================

// PresentationRequest is an OpenID4VP Authorization Request (OpenID4VP 1.0
// §5) passed by value: a DCQL query for the presentations a Verifier
// requests, the nonce and state binding the response to it, and — with
// Response Mode direct_post — the response_uri the Wallet POSTs it to.
type PresentationRequest struct {
	ClientId     string
	ResponseType string
	ResponseMode string
	ResponseUri  string
	Nonce        string
	State        string
	DcqlQuery    *DcqlQuery
}

// NewPresentationRequest constructs a direct_post PresentationRequest for
// query, identifying the Verifier by the redirect_uri Client Identifier
// Prefix and responseUri.
func NewPresentationRequest(responseUri, nonce, state string, query *DcqlQuery) *PresentationRequest {
	return &PresentationRequest{
		ClientId:     ClientIdPrefixRedirectUri + responseUri,
		ResponseType: ResponseTypeVpToken,
		ResponseMode: ResponseModeDirectPost,
		ResponseUri:  responseUri,
		Nonce:        nonce,
		State:        state,
		DcqlQuery:    query,
	}
}

// ToRequestUrl renders req as the openid4vp:// URI a Wallet is invoked
// with, its parameters passed by value, dcql_query as JSON.
func (req *PresentationRequest) ToRequestUrl() (string, error) {
	query, err := json.Marshal(req.DcqlQuery)
	if err != nil {
		return "", fmt.Errorf("encode dcql_query: %w", err)
	}
	values := url.Values{}
	values.Set("client_id", req.ClientId)
	values.Set("response_type", req.ResponseType)
	values.Set("response_mode", req.ResponseMode)
	values.Set("response_uri", req.ResponseUri)
	values.Set("nonce", req.Nonce)
	setIfNotEmpty(values, "state", req.State)
	values.Set("dcql_query", string(query))
	return PresentationRequestScheme + "://?" + values.Encode(), nil
}

// PresentationResponse ================================================================================================

// PresentationResponse is an OpenID4VP Authorization Response sent with
// Response Mode direct_post (OpenID4VP 1.0 §8.1, §8.2): the VP Token —
// presentations by credential query id — and the request's state.
type PresentationResponse struct {
	VpToken map[string][]string
	State   string
}

// NewPresentationResponse constructs a PresentationResponse.
func NewPresentationResponse(vpToken map[string][]string, state string) *PresentationResponse {
	return &PresentationResponse{VpToken: vpToken, State: state}
}

// ToValues renders resp as the form parameters POSTed to the response_uri,
// vp_token as JSON.
func (resp *PresentationResponse) ToValues() (url.Values, error) {
	vpToken, err := json.Marshal(resp.VpToken)
	if err != nil {
		return nil, fmt.Errorf("encode vp_token: %w", err)
	}
	values := url.Values{}
	values.Set("vp_token", string(vpToken))
	setIfNotEmpty(values, "state", resp.State)
	return values, nil
}

// DirectPostResponse ==================================================================================================

// DirectPostResponse is the Verifier's JSON response to a successful
// direct_post (OpenID4VP 1.0 §8.2): optionally, the RedirectUri the Wallet
// sends the user agent to next. Board is this project's extension, which
// no spec defines: a boarding gate's decision to let the passenger board.
type DirectPostResponse struct {
	RedirectUri string `json:"redirect_uri,omitempty"`
	Board       bool   `json:"board,omitempty"`
}

// NewDirectPostResponse constructs a DirectPostResponse.
func NewDirectPostResponse(redirectUri string) *DirectPostResponse {
	return &DirectPostResponse{RedirectUri: redirectUri}
}

// WithBoard sets r's boarding decision. Returns r.
func (r *DirectPostResponse) WithBoard(board bool) *DirectPostResponse {
	r.Board = board
	return r
}

// KeyBindingClaims ====================================================================================================

// KeyBindingClaims are an SD-JWT Key Binding JWT's claims (IETF SD-JWT):
// when it was created, the Verifier it's for (Aud, the full Client
// Identifier), the request's Nonce, and SdHash, the digest of the
// presented SD-JWT it binds.
type KeyBindingClaims struct {
	IssuedAt int64  `json:"iat"`
	Audience string `json:"aud"`
	Nonce    string `json:"nonce"`
	SdHash   string `json:"sd_hash"`
}

// NewKeyBindingClaims constructs KeyBindingClaims.
func NewKeyBindingClaims(issuedAt int64, audience, nonce, sdHash string) KeyBindingClaims {
	return KeyBindingClaims{IssuedAt: issuedAt, Audience: audience, Nonce: nonce, SdHash: sdHash}
}

// VpJwtClaims =========================================================================================================

// VpJwtClaims are a jwt_vc_json Verifiable Presentation's JWT claims
// (OpenID4VP 1.0 Appendix B.1, W3C VC Data Model 1.1 JWT encoding): the
// Verifier it's for (Aud, the full Client Identifier), the request's
// Nonce, and the presentation carrying the credentials.
type VpJwtClaims struct {
	IssuedAt int64                  `json:"iat"`
	Audience string                 `json:"aud"`
	Nonce    string                 `json:"nonce"`
	Vp       VerifiablePresentation `json:"vp"`
}

// NewVpJwtClaims constructs VpJwtClaims presenting credentials.
func NewVpJwtClaims(issuedAt int64, audience, nonce string, credentials ...string) VpJwtClaims {
	return VpJwtClaims{IssuedAt: issuedAt, Audience: audience, Nonce: nonce, Vp: NewVerifiablePresentation(credentials...)}
}

// VerifiablePresentation ==============================================================================================

// VerifiablePresentation is a W3C Verifiable Presentation (VC Data Model
// 1.1) carrying JWT-encoded credentials.
type VerifiablePresentation struct {
	Context              []string `json:"@context"`
	Type                 []string `json:"type"`
	VerifiableCredential []string `json:"verifiableCredential"`
}

// NewVerifiablePresentation constructs a VerifiablePresentation of
// credentials.
func NewVerifiablePresentation(credentials ...string) VerifiablePresentation {
	return VerifiablePresentation{
		Context:              []string{"https://www.w3.org/2018/credentials/v1"},
		Type:                 []string{"VerifiablePresentation"},
		VerifiableCredential: credentials,
	}
}

// Functions -----------------------------------------------------------------------------------------------------------

// ParsePresentationRequest parses an openid4vp:// URI into the
// PresentationRequest it passes by value, requiring Response Type
// vp_token, Response Mode direct_post, a nonce, a valid DCQL query, and a
// redirect_uri Client Identifier naming the response_uri.
func ParsePresentationRequest(requestUrl string) (*PresentationRequest, error) {
	u, err := url.Parse(requestUrl)
	if err != nil {
		return nil, fmt.Errorf("parse presentation request: %w", err)
	}
	if u.Scheme != PresentationRequestScheme {
		return nil, fmt.Errorf("parse presentation request: unsupported scheme %q", u.Scheme)
	}
	q := u.Query()

	req := &PresentationRequest{
		ClientId:     q.Get("client_id"),
		ResponseType: q.Get("response_type"),
		ResponseMode: q.Get("response_mode"),
		ResponseUri:  q.Get("response_uri"),
		Nonce:        q.Get("nonce"),
		State:        q.Get("state"),
	}
	switch {
	case req.ResponseType != ResponseTypeVpToken:
		return nil, fmt.Errorf("parse presentation request: unsupported response_type %q", req.ResponseType)
	case req.ResponseMode != ResponseModeDirectPost:
		return nil, fmt.Errorf("parse presentation request: unsupported response_mode %q", req.ResponseMode)
	case req.Nonce == "":
		return nil, fmt.Errorf("parse presentation request: nonce is required")
	case !strings.HasPrefix(req.ClientId, ClientIdPrefixRedirectUri):
		return nil, fmt.Errorf("parse presentation request: unsupported client_id %q", req.ClientId)
	case req.ResponseUri == "" || req.ClientId != ClientIdPrefixRedirectUri+req.ResponseUri:
		return nil, fmt.Errorf("parse presentation request: client_id doesn't name response_uri %q", req.ResponseUri)
	}

	if req.DcqlQuery, err = ParseDcqlQuery([]byte(q.Get("dcql_query"))); err != nil {
		return nil, err
	}
	return req, nil
}

// ParsePresentationResponse parses direct_post form parameters into the
// PresentationResponse they carry, requiring a vp_token.
func ParsePresentationResponse(values url.Values) (*PresentationResponse, error) {
	raw := values.Get("vp_token")
	if raw == "" {
		return nil, fmt.Errorf("vp_token is required")
	}
	var vpToken map[string][]string
	if err := json.Unmarshal([]byte(raw), &vpToken); err != nil {
		return nil, fmt.Errorf("decode vp_token: %w", err)
	}
	return NewPresentationResponse(vpToken, values.Get("state")), nil
}
