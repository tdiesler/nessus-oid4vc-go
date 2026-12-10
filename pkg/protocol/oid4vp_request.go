package protocol

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// OpenID4VP 1.0 request and response values this project uses.
const (

	// ClientIdPrefixX509Hash is the Client Identifier Prefix whose
	// remainder is the base64url SHA-256 hash of the DER-encoded leaf
	// certificate the Verifier signs its Request Object with (OpenID4VP 1.0
	// §5.9.3).
	ClientIdPrefixX509Hash = "x509_hash:"

	// KeyBindingJwtType is the typ header of an SD-JWT Key Binding JWT
	// (IETF SD-JWT, Key Binding JWT).
	KeyBindingJwtType = "kb+jwt"

	// RequestObjectAudience is a Request Object's aud with static Wallet
	// discovery (OpenID4VP 1.0 §5.8).
	RequestObjectAudience = "https://self-issued.me/v2"

	// RequestObjectType is a Request Object's typ header (OpenID4VP 1.0 §5).
	RequestObjectType = "oauth-authz-req+jwt"

	// PresentationRequestScheme is the URI scheme of an Authorization
	// Request a Wallet is invoked with (OpenID4VP 1.0).
	PresentationRequestScheme = "openid4vp"

	// ResponseModeDirectPost has the Wallet POST its response to the
	// response_uri (OpenID4VP 1.0 §8.2).
	ResponseModeDirectPost = "direct_post"

	// ResponseTypeVpToken requests a VP Token (OpenID4VP 1.0 §5.6).
	ResponseTypeVpToken = "vp_token"
)

// PresentationRequest ====================================================================================================

// PresentationRequest is an OpenID4VP Authorization Request (OpenID4VP 1.0
// §5), the claims of the signed Request Object it travels as: a DCQL query
// for the presentations a Verifier requests, the nonce and state binding
// the response to it, and — with Response Mode direct_post — the
// response_uri the Wallet POSTs it to.
type PresentationRequest struct {
	Audience     string     `json:"aud"`
	ClientId     string     `json:"client_id"`
	ResponseType string     `json:"response_type"`
	ResponseMode string     `json:"response_mode"`
	ResponseUri  string     `json:"response_uri"`
	Nonce        string     `json:"nonce"`
	State        string     `json:"state,omitempty"`
	DcqlQuery    *DcqlQuery `json:"dcql_query"`
}

// NewPresentationRequest constructs a direct_post PresentationRequest for
// query from the Verifier clientId, answered at responseUri.
func NewPresentationRequest(clientId, responseUri, nonce, state string, query *DcqlQuery) *PresentationRequest {
	return &PresentationRequest{
		Audience:     RequestObjectAudience,
		ClientId:     clientId,
		ResponseType: ResponseTypeVpToken,
		ResponseMode: ResponseModeDirectPost,
		ResponseUri:  responseUri,
		Nonce:        nonce,
		State:        state,
		DcqlQuery:    query,
	}
}

// ToRequestUrl renders the openid4vp:// URI a Wallet is invoked with,
// passing requestObject — req, signed — by value next to req's client_id
// (OpenID4VP 1.0 §5, RFC 9101).
func (req *PresentationRequest) ToRequestUrl(requestObject string) string {
	values := url.Values{}
	values.Set("client_id", req.ClientId)
	values.Set("request", requestObject)
	return PresentationRequestScheme + "://?" + values.Encode()
}

// Validate checks req is a request this project answers: the static
// discovery audience, Response Type vp_token, Response Mode direct_post, a
// response_uri, a nonce, an x509_hash Client Identifier, and a valid DCQL
// query.
func (req *PresentationRequest) Validate() error {
	switch {
	case req.Audience != RequestObjectAudience:
		return fmt.Errorf("presentation request: unsupported aud %q", req.Audience)
	case req.ResponseType != ResponseTypeVpToken:
		return fmt.Errorf("presentation request: unsupported response_type %q", req.ResponseType)
	case req.ResponseMode != ResponseModeDirectPost:
		return fmt.Errorf("presentation request: unsupported response_mode %q", req.ResponseMode)
	case req.ResponseUri == "":
		return fmt.Errorf("presentation request: response_uri is required")
	case req.Nonce == "":
		return fmt.Errorf("presentation request: nonce is required")
	case !strings.HasPrefix(req.ClientId, ClientIdPrefixX509Hash):
		return fmt.Errorf("presentation request: unsupported client_id %q", req.ClientId)
	case req.DcqlQuery == nil:
		return fmt.Errorf("presentation request: dcql_query is required")
	}
	return req.DcqlQuery.Validate()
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

// ParsePresentationRequestObject parses a verified Request Object's
// payload into the PresentationRequest it carries, which must Validate.
func ParsePresentationRequestObject(payload []byte) (*PresentationRequest, error) {
	var req PresentationRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return nil, fmt.Errorf("presentation request: decode request object: %w", err)
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	return &req, nil
}

// ParsePresentationRequestUrl parses an openid4vp:// URI into its
// client_id and the Request Object it passes by value, both required.
func ParsePresentationRequestUrl(requestUrl string) (clientId, requestObject string, err error) {
	u, err := url.Parse(requestUrl)
	if err != nil {
		return "", "", fmt.Errorf("parse presentation request: %w", err)
	}
	if u.Scheme != PresentationRequestScheme {
		return "", "", fmt.Errorf("parse presentation request: unsupported scheme %q", u.Scheme)
	}
	q := u.Query()
	clientId, requestObject = q.Get("client_id"), q.Get("request")
	if clientId == "" || requestObject == "" {
		return "", "", fmt.Errorf("parse presentation request: client_id and request are required")
	}
	return clientId, requestObject, nil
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

// X509HashClientId returns the x509_hash Client Identifier of the Verifier
// whose leaf certificate is leaf (OpenID4VP 1.0 §5.9.3).
func X509HashClientId(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.Raw)
	return ClientIdPrefixX509Hash + base64.RawURLEncoding.EncodeToString(sum[:])
}
