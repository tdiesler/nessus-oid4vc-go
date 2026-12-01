package protocol

import (
	"net/url"
)

// AuthorizationRequest ================================================================================================

// AuthorizationRequest is a general OAuth 2.0 Authorization Request: a GET
// against an authorization server's authorization endpoint. The shape is
// shared across grant types (Authorization Code, RFC 6749 §4.1.1; Implicit,
// §4.2.1; ...) — they differ only in response_type — extended with
// OID4VCI's issuer_state (OID4VCI §5.1.3).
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

	// IssuerState is OPTIONAL: the issuer_state of the credential offer the
	// request redeems (OID4VCI §5.1.3).
	IssuerState string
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

// ToRequestUrl renders the request as the URL a user-agent is sent to.
// RedirectUri, Scope, and IssuerState are omitted entirely when unset,
// since they're optional — unlike an empty client_id or response_type, an
// empty optional parameter is not the same thing as omitting it.
func (req *AuthorizationRequest) ToRequestUrl() string {
	q := url.Values{}
	q.Set("client_id", req.ClientId)
	q.Set("response_type", req.ResponseType)
	if req.RedirectUri != "" {
		q.Set("redirect_uri", req.RedirectUri)
	}
	if req.Scope != "" {
		q.Set("scope", req.Scope)
	}
	if req.IssuerState != "" {
		q.Set("issuer_state", req.IssuerState)
	}
	return req.Endpoint + "?" + q.Encode()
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
