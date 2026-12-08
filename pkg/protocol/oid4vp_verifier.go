package protocol

// Statuses of a VerificationResult.
const (
	VerificationStatusPending  = "pending"
	VerificationStatusRejected = "rejected"
	VerificationStatusVerified = "verified"
)

// CreatePresentationRequest ===========================================================================================

// CreatePresentationRequest is the body of a request to this project's
// verifier to create a presentation request — no specification defines
// how a requesting party obtains one: the Label naming what it's for, and
// the requesting party's own DCQL query.
type CreatePresentationRequest struct {
	Label     string     `json:"label"`
	DcqlQuery *DcqlQuery `json:"dcql_query"`
}

// NewCreatePresentationRequest constructs a CreatePresentationRequest.
func NewCreatePresentationRequest(label string, query *DcqlQuery) *CreatePresentationRequest {
	return &CreatePresentationRequest{Label: label, DcqlQuery: query}
}

// PresentationRequestCreated ==========================================================================================

// PresentationRequestCreated is this project's verifier's response to a
// CreatePresentationRequest: the RequestId its result is retrieved by, and
// the RequestUri — the openid4vp:// Authorization Request — a wallet is
// invoked with.
type PresentationRequestCreated struct {
	RequestId  string `json:"request_id"`
	RequestUri string `json:"request_uri"`
}

// NewPresentationRequestCreated constructs a PresentationRequestCreated.
func NewPresentationRequestCreated(requestId, requestUri string) *PresentationRequestCreated {
	return &PresentationRequestCreated{RequestId: requestId, RequestUri: requestUri}
}

// VerificationResult ==================================================================================================

// VerificationResult is a presentation request's outcome as this
// project's verifier reports it to the request's creator: its Status, the
// Error a rejection names, and — once verified — the verified Credentials
// by credential query id.
type VerificationResult struct {
	Status      string                         `json:"status"`
	Error       string                         `json:"error,omitempty"`
	Credentials map[string]*VerifiedCredential `json:"credentials,omitempty"`
}

// NewVerificationResult constructs a VerificationResult with status.
func NewVerificationResult(status string) *VerificationResult {
	return &VerificationResult{Status: status}
}

// WithCredentials sets r's verified credentials. Returns r.
func (r *VerificationResult) WithCredentials(credentials map[string]*VerifiedCredential) *VerificationResult {
	r.Credentials = credentials
	return r
}

// WithError sets the error r's rejection names. Returns r.
func (r *VerificationResult) WithError(err error) *VerificationResult {
	r.Error = err.Error()
	return r
}

// VerifiedCredential ==================================================================================================

// VerifiedCredential is one verified presentation's credential: its
// Format, the Issuer that signed it, the Subject it's about, and its
// Claims — an SD-JWT VC's disclosed payload, or a jwt_vc_json credential's
// Verifiable Credential object.
type VerifiedCredential struct {
	Format  string         `json:"format"`
	Issuer  string         `json:"issuer"`
	Subject string         `json:"subject"`
	Claims  map[string]any `json:"claims"`
}

// NewVerifiedCredential constructs a VerifiedCredential.
func NewVerifiedCredential(format, issuer, subject string, claims map[string]any) *VerifiedCredential {
	return &VerifiedCredential{Format: format, Issuer: issuer, Subject: subject, Claims: claims}
}
