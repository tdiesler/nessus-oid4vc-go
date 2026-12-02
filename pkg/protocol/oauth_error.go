package protocol

import (
	"fmt"
)

// OAuth 2.0 token endpoint error codes (RFC 6749 §5.2).
const (
	ErrorInvalidRequest       = "invalid_request"
	ErrorInvalidClient        = "invalid_client"
	ErrorInvalidGrant         = "invalid_grant"
	ErrorUnauthorizedClient   = "unauthorized_client"
	ErrorUnsupportedGrantType = "unsupported_grant_type"
	ErrorInvalidScope         = "invalid_scope"
)

// OAuth 2.0 authorization endpoint error codes (RFC 6749 §4.1.2.1), beyond
// those shared with the token endpoint.
const (
	ErrorAccessDenied            = "access_denied"
	ErrorUnsupportedResponseType = "unsupported_response_type"
	ErrorServerError             = "server_error"
)

// OAuth 2.0 Bearer Token error codes (RFC 6750 §3.1), beyond
// invalid_request.
const (
	ErrorInvalidToken      = "invalid_token"
	ErrorInsufficientScope = "insufficient_scope"
)

// OID4VCI Credential Endpoint error codes (OID4VCI §8.3.1.2).
const (
	ErrorInvalidCredentialRequest       = "invalid_credential_request"
	ErrorUnknownCredentialConfiguration = "unknown_credential_configuration"
	ErrorUnknownCredentialIdentifier    = "unknown_credential_identifier"
	ErrorInvalidProof                   = "invalid_proof"
	ErrorInvalidNonce                   = "invalid_nonce"
	ErrorInvalidEncryptionParameters    = "invalid_encryption_parameters"
	ErrorCredentialRequestDenied        = "credential_request_denied"
)

// ErrorResponse =======================================================================================================

// ErrorResponse is the error shape shared by OAuth 2.0 (RFC 6749 §4.1.2.1,
// §5.2), Bearer Token usage (RFC 6750 §3), and OID4VCI's Credential
// Endpoint (OID4VCI §8.3.1): an error code and optional human-readable
// description. It is also a Go error, so protocol logic can return it for
// a transport to render in whichever form its endpoint requires.
type ErrorResponse struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

// NewErrorResponse constructs an ErrorResponse of code, its description
// formatted from format and args.
func NewErrorResponse(code, format string, args ...any) *ErrorResponse {
	return &ErrorResponse{
		Code:        code,
		Description: fmt.Sprintf(format, args...),
	}
}

// Error renders resp as its code, followed by its description when present.
func (resp *ErrorResponse) Error() string {
	if resp.Description == "" {
		return resp.Code
	}
	return resp.Code + ": " + resp.Description
}
