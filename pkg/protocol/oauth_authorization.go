package protocol

import (
	"encoding/json"
	"fmt"
	"net/url"
)

// AuthorizationRequest ================================================================================================

// AuthorizationRequest is a general OAuth 2.0 Authorization Request: a GET
// against an authorization server's authorization endpoint. The shape is
// shared across grant types (Authorization Code, RFC 6749 §4.1.1; Implicit,
// §4.2.1; ...) — they differ only in response_type — extended with
// OID4VCI's authorization_details (OID4VCI §5.1.1, RFC 9396 §2) and
// issuer_state (OID4VCI §5.1.3).
type AuthorizationRequest struct {
	Endpoint string

	// ClientId is REQUIRED.
	ClientId string

	// ResponseType is REQUIRED; "code" for the Authorization Code grant.
	ResponseType string

	// RedirectUri is OPTIONAL.
	RedirectUri string

	// Scope is OPTIONAL.
	Scope string

	// State is RECOMMENDED: an opaque value the authorization server
	// returns unchanged in its AuthorizationResponse.
	State string

	// IssuerState is OPTIONAL: the issuer_state of the credential offer the
	// request redeems (OID4VCI §5.1.3).
	IssuerState string

	// AuthorizationDetails is OPTIONAL: the credentials the request asks
	// authorization for, as an alternative to naming them by scope
	// (OID4VCI §5.1.1).
	AuthorizationDetails []AuthorizationDetail
}

// NewAuthorizationRequest constructs an AuthorizationRequest. endpoint and
// clientId are required, as is response_type — defaulted here to "code"
// (the Authorization Code grant) as a convenience; override it via
// WithResponseType for other grants. redirectUri and scope are optional,
// left to the With* methods.
func NewAuthorizationRequest(endpoint, clientId string) *AuthorizationRequest {
	return &AuthorizationRequest{
		Endpoint:     endpoint,
		ClientId:     clientId,
		ResponseType: "code",
	}
}

// WithAuthorizationDetails sets req's authorization_details (OID4VCI
// §5.1.1). Returns req.
func (req *AuthorizationRequest) WithAuthorizationDetails(details ...AuthorizationDetail) *AuthorizationRequest {
	req.AuthorizationDetails = details
	return req
}

// WithIssuerState sets req's issuer_state (OID4VCI §5.1.3), binding it to
// the credential offer carrying it. Returns req.
func (req *AuthorizationRequest) WithIssuerState(issuerState string) *AuthorizationRequest {
	req.IssuerState = issuerState
	return req
}

// WithRedirectUri sets req's redirect_uri. Returns req.
func (req *AuthorizationRequest) WithRedirectUri(redirectUri string) *AuthorizationRequest {
	req.RedirectUri = redirectUri
	return req
}

// WithResponseType sets req's response_type. Returns req.
func (req *AuthorizationRequest) WithResponseType(responseType string) *AuthorizationRequest {
	req.ResponseType = responseType
	return req
}

// WithScope sets req's scope. Returns req.
func (req *AuthorizationRequest) WithScope(scope string) *AuthorizationRequest {
	req.Scope = scope
	return req
}

// WithState sets req's state. Returns req.
func (req *AuthorizationRequest) WithState(state string) *AuthorizationRequest {
	req.State = state
	return req
}

// ToRequestUrl renders the request as the URL a user-agent is sent to: its
// Endpoint with ToValues as query string.
func (req *AuthorizationRequest) ToRequestUrl() string {
	return req.Endpoint + "?" + req.ToValues().Encode()
}

// ToValues renders the request's parameters, authorization_details as its
// JSON array. RedirectUri, Scope, State, IssuerState, and
// AuthorizationDetails are omitted entirely when unset, since they're
// optional — unlike an empty client_id or response_type, an empty optional
// parameter is not the same thing as omitting it.
func (req *AuthorizationRequest) ToValues() url.Values {
	values := url.Values{}
	values.Set("client_id", req.ClientId)
	values.Set("response_type", req.ResponseType)
	setIfNotEmpty(values, "redirect_uri", req.RedirectUri)
	setIfNotEmpty(values, "scope", req.Scope)
	setIfNotEmpty(values, "state", req.State)
	setIfNotEmpty(values, "issuer_state", req.IssuerState)
	if len(req.AuthorizationDetails) > 0 {

		// A slice of plain string fields always marshals
		data, _ := json.Marshal(req.AuthorizationDetails)
		values.Set("authorization_details", string(data))
	}
	return values
}

// AuthorizationResponse ===============================================================================================

// AuthorizationResponse is an OAuth 2.0 Authorization Response (RFC 6749
// §4.1.2) or its Error Response (§4.1.2.1): the query parameters the
// authorization server redirects the user-agent back to the client's
// redirect_uri with.
type AuthorizationResponse struct {

	// Code is REQUIRED on success.
	Code string

	// State is REQUIRED if the request carried one, echoing it unchanged.
	State string

	// Error is REQUIRED on failure: an RFC 6749 §4.1.2.1 error code.
	Error string

	// ErrorDescription is OPTIONAL on failure: human-readable detail.
	ErrorDescription string
}

// NewAuthorizationResponse constructs a successful AuthorizationResponse
// carrying code and state.
func NewAuthorizationResponse(code, state string) AuthorizationResponse {
	return AuthorizationResponse{
		Code:  code,
		State: state,
	}
}

// NewAuthorizationErrorResponse constructs an AuthorizationResponse
// reporting errResp, echoing state (RFC 6749 §4.1.2.1).
func NewAuthorizationErrorResponse(errResp *ErrorResponse, state string) AuthorizationResponse {
	return AuthorizationResponse{
		State:            state,
		Error:            errResp.Code,
		ErrorDescription: errResp.Description,
	}
}

// Err returns resp's error as an *ErrorResponse, or nil for a successful
// response.
func (resp AuthorizationResponse) Err() error {
	if resp.Error == "" {
		return nil
	}
	return NewErrorResponse(resp.Error, "%s", resp.ErrorDescription)
}

// ToRedirectUrl renders resp as redirectUri with resp's parameters added
// to its query string — keeping any query redirectUri already has (RFC
// 6749 §3.1.2) — omitting unset parameters.
func (resp AuthorizationResponse) ToRedirectUrl(redirectUri string) (string, error) {
	callback, err := url.Parse(redirectUri)
	if err != nil {
		return "", fmt.Errorf("parse redirect_uri %q: %w", redirectUri, err)
	}
	q := callback.Query()
	setIfNotEmpty(q, "code", resp.Code)
	setIfNotEmpty(q, "state", resp.State)
	setIfNotEmpty(q, "error", resp.Error)
	setIfNotEmpty(q, "error_description", resp.ErrorDescription)
	callback.RawQuery = q.Encode()
	return callback.String(), nil
}

// AuthorizationDetailTypeOpenIdCredential is the authorization_details
// type OID4VCI defines for credential issuance (OID4VCI §5.1.1).
const AuthorizationDetailTypeOpenIdCredential = "openid_credential"

// AuthorizationDetail =================================================================================================

// AuthorizationDetail is one entry of an OAuth 2.0 Rich Authorization
// Requests authorization_details array (RFC 9396 §2), in OID4VCI's
// "openid_credential" profile (OID4VCI §5.1.1): the
// credential_configuration_id requested or granted, and — in a Token
// Response (OID4VCI §6.2) — the credential_identifiers to request it with
// at the Credential Endpoint. IssuedCredentialId is Keycloak's addition,
// naming the credential it recorded as issued against this detail.
type AuthorizationDetail struct {
	Type                      string   `json:"type"`
	CredentialConfigurationId string   `json:"credential_configuration_id,omitempty"`
	CredentialIdentifiers     []string `json:"credential_identifiers,omitempty"`
	IssuedCredentialId        string   `json:"issued_credential_id,omitempty"`
}

// NewAuthorizationDetail constructs an AuthorizationDetail of detailType for
// credentialConfigurationId, naming credentialIdentifiers.
func NewAuthorizationDetail(detailType, credentialConfigurationId string, credentialIdentifiers []string) AuthorizationDetail {
	return AuthorizationDetail{
		Type:                      detailType,
		CredentialConfigurationId: credentialConfigurationId,
		CredentialIdentifiers:     credentialIdentifiers,
	}
}

// Functions -----------------------------------------------------------------------------------------------------------

// ParseAuthorizationRequest parses an authorization request's parameters
// — a GET's query string, or a POST's form body. The result has no
// Endpoint: that's where the request was received, not part of it.
func ParseAuthorizationRequest(values url.Values) *AuthorizationRequest {
	return NewAuthorizationRequest("", values.Get("client_id")).
		WithResponseType(values.Get("response_type")).
		WithRedirectUri(values.Get("redirect_uri")).
		WithScope(values.Get("scope")).
		WithState(values.Get("state")).
		WithIssuerState(values.Get("issuer_state"))
}

// ParseAuthorizationResponse parses an authorization response's query
// parameters, as received at the client's redirect_uri.
func ParseAuthorizationResponse(values url.Values) AuthorizationResponse {
	resp := NewAuthorizationResponse(values.Get("code"), values.Get("state"))
	resp.Error = values.Get("error")
	resp.ErrorDescription = values.Get("error_description")
	return resp
}
