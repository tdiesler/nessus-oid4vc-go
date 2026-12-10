package protocol

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Response types of Keycloak's create-credential-offer endpoint.
const (
	OfferResponseQr    = "qr"
	OfferResponseUri   = "uri"
	OfferResponseUriQr = "uri_qr"
)

// QR code dimensions, in pixels, of Keycloak's create-credential-offer
// endpoint: the width and height a QR code response type renders at when
// none is requested, and the largest it accepts.
const (
	OfferQrDefaultSize = 200
	OfferQrMaxSize     = 800
)

// CreateCredentialOfferRequest ========================================================================================

// CreateCredentialOfferRequest is the query of a request to Keycloak's
// create-credential-offer endpoint — no specification defines offer
// creation — for an offer of CredentialConfigurationId bound to
// TargetUser: carrying a pre-authorized_code grant with PreAuthorized,
// otherwise an authorization_code grant, and a generated tx_code with
// TxCode. Type selects the response shape (OfferResponseUri, ...); empty
// leaves it to the issuer's default. Width and Height size a QR code
// response type's image, in pixels; zero leaves them to the issuer's
// default.
type CreateCredentialOfferRequest struct {
	CredentialConfigurationId string
	TargetUser                string
	PreAuthorized             bool
	TxCode                    bool
	Type                      string
	Width                     int
	Height                    int
}

// NewCreateCredentialOfferRequest constructs a CreateCredentialOfferRequest
// for an authorization_code grant offer of credentialConfigurationId bound
// to targetUser.
func NewCreateCredentialOfferRequest(credentialConfigurationId, targetUser string) *CreateCredentialOfferRequest {
	return &CreateCredentialOfferRequest{
		CredentialConfigurationId: credentialConfigurationId,
		TargetUser:                targetUser,
	}
}

// WithPreAuthorized sets whether req's offer carries a pre-authorized_code
// grant. Returns req.
func (req *CreateCredentialOfferRequest) WithPreAuthorized(preAuthorized bool) *CreateCredentialOfferRequest {
	req.PreAuthorized = preAuthorized
	return req
}

// WithQrSize sets the width and height of req's QR code image, in pixels.
// Returns req.
func (req *CreateCredentialOfferRequest) WithQrSize(width, height int) *CreateCredentialOfferRequest {
	req.Width = width
	req.Height = height
	return req
}

// WithTxCode sets whether the issuer generates a tx_code for req's offer.
// Returns req.
func (req *CreateCredentialOfferRequest) WithTxCode(txCode bool) *CreateCredentialOfferRequest {
	req.TxCode = txCode
	return req
}

// WithType sets req's response type. Returns req.
func (req *CreateCredentialOfferRequest) WithType(responseType string) *CreateCredentialOfferRequest {
	req.Type = responseType
	return req
}

// ToValues renders req as its query parameters. pre_authorized is always
// sent explicitly rather than left to the issuer's default; tx_code only
// when set, type only when non-empty, and width and height only when
// non-zero.
func (req *CreateCredentialOfferRequest) ToValues() url.Values {
	values := url.Values{}
	values.Set("credential_configuration_id", req.CredentialConfigurationId)
	values.Set("target_user", req.TargetUser)
	values.Set("pre_authorized", strconv.FormatBool(req.PreAuthorized))
	if req.TxCode {
		values.Set("tx_code", "true")
	}
	setIfNotEmpty(values, "type", req.Type)
	if req.Width != 0 {
		values.Set("width", strconv.Itoa(req.Width))
	}
	if req.Height != 0 {
		values.Set("height", strconv.Itoa(req.Height))
	}
	return values
}

// CredentialOfferURI ==================================================================================================

// CredentialOfferURI is the response of Keycloak's create-credential-offer
// endpoint — no specification defines offer creation — referencing the
// credential offer the issuer holds: the offer is fetchable at Issuer +
// "/" + Nonce, its credential_offer_uri (OID4VCI §4.1.3), and TxCode is
// the transaction code the issuer generated for a pre-authorized offer, if
// any. QrCode is the issuer's base64 PNG data URI encoding OfferLink, and
// QrPng that PNG decoded, when one was requested; an OfferResponseQr
// response carries only QrPng.
type CredentialOfferURI struct {
	Issuer string `json:"issuer,omitempty"`
	Nonce  string `json:"nonce,omitempty"`
	TxCode string `json:"tx_code,omitempty"`
	QrCode string `json:"qr_code,omitempty"`
	QrPng  []byte `json:"-"`
}

// NewCredentialOfferURI constructs a CredentialOfferURI for the offer
// fetchable at issuer + "/" + nonce.
func NewCredentialOfferURI(issuer, nonce string) *CredentialOfferURI {
	return &CredentialOfferURI{
		Issuer: issuer,
		Nonce:  nonce,
	}
}

// OfferLink returns o as an OID4VCI credential offer by reference
// (OID4VCI §4.1.3) — openid-credential-offer://?credential_offer_uri=... —
// the form a wallet consumes, or "" when o carries no issuer/nonce.
func (o *CredentialOfferURI) OfferLink() string {
	if o.OfferURI() == "" {
		return ""
	}
	return "openid-credential-offer://?credential_offer_uri=" + url.QueryEscape(o.OfferURI())
}

// OfferURI returns the credential_offer_uri the offer is fetchable at —
// Issuer + "/" + Nonce — or "" when o carries no issuer/nonce.
func (o *CredentialOfferURI) OfferURI() string {
	if o.Issuer == "" || o.Nonce == "" {
		return ""
	}
	return o.Issuer + "/" + o.Nonce
}

// CredentialOffer =====================================================================================================

// CredentialOffer is an OID4VCI Credential Offer (OID4VCI §4.1.1): the
// issuer offering it, the credential configurations offered, and the
// grants the wallet may redeem it with. A wallet receives it by value or,
// as here, by reference via a credential_offer_uri (OID4VCI §4.1.3).
type CredentialOffer struct {
	CredentialIssuer           string                `json:"credential_issuer"`
	CredentialConfigurationIds []string              `json:"credential_configuration_ids"`
	Grants                     CredentialOfferGrants `json:"grants,omitempty"`
}

// NewCredentialOffer constructs a CredentialOffer from credentialIssuer
// for credentialConfigurationIds, redeemable with grants.
func NewCredentialOffer(credentialIssuer string, credentialConfigurationIds []string, grants CredentialOfferGrants) CredentialOffer {
	return CredentialOffer{
		CredentialIssuer:           credentialIssuer,
		CredentialConfigurationIds: credentialConfigurationIds,
		Grants:                     grants,
	}
}

// CredentialOfferGrants ===============================================================================================

// CredentialOfferGrants is a CredentialOffer's grants object (OID4VCI
// §4.1.1), keyed by grant type: at most one authorization_code and one
// pre-authorized_code grant.
type CredentialOfferGrants struct {
	AuthorizationCode *AuthorizationCodeGrant `json:"authorization_code,omitempty"`
	PreAuthorizedCode *PreAuthorizedCodeGrant `json:"urn:ietf:params:oauth:grant-type:pre-authorized_code,omitempty"`
}

// NewCredentialOfferGrants constructs a CredentialOfferGrants of
// authorizationCode and preAuthorizedCode, either of which may be nil.
func NewCredentialOfferGrants(authorizationCode *AuthorizationCodeGrant, preAuthorizedCode *PreAuthorizedCodeGrant) CredentialOfferGrants {
	return CredentialOfferGrants{
		AuthorizationCode: authorizationCode,
		PreAuthorizedCode: preAuthorizedCode,
	}
}

// Types returns g's grant types, comma-separated, in the order
// authorization_code, pre-authorized_code.
func (g CredentialOfferGrants) Types() string {
	var types []string
	if g.AuthorizationCode != nil {
		types = append(types, "authorization_code")
	}
	if g.PreAuthorizedCode != nil {
		types = append(types, "pre-authorized_code")
	}
	return strings.Join(types, ",")
}

// AuthorizationCodeGrant ==============================================================================================

// AuthorizationCodeGrant is a CredentialOffer's authorization_code grant
// (OID4VCI §4.1.1): IssuerState, when present, is passed back in the
// wallet's Authorization Request (OID4VCI §5.1.3), binding it to this
// offer.
type AuthorizationCodeGrant struct {
	IssuerState         string `json:"issuer_state,omitempty"`
	AuthorizationServer string `json:"authorization_server,omitempty"`
}

// NewAuthorizationCodeGrant constructs an AuthorizationCodeGrant carrying
// issuerState.
func NewAuthorizationCodeGrant(issuerState string) *AuthorizationCodeGrant {
	return &AuthorizationCodeGrant{IssuerState: issuerState}
}

// PreAuthorizedCodeGrant ==============================================================================================

// PreAuthorizedCodeGrant is a CredentialOffer's pre-authorized_code grant
// (OID4VCI §4.1.1): the code the wallet exchanges at the token endpoint
// (OID4VCI §6.1), and TxCode, when present, describing the transaction
// code that must accompany it.
type PreAuthorizedCodeGrant struct {
	PreAuthorizedCode   string  `json:"pre-authorized_code"`
	TxCode              *TxCode `json:"tx_code,omitempty"`
	AuthorizationServer string  `json:"authorization_server,omitempty"`
}

// NewPreAuthorizedCodeGrant constructs a PreAuthorizedCodeGrant for
// preAuthorizedCode, requiring a transaction code shaped by txCode when
// non-nil.
func NewPreAuthorizedCodeGrant(preAuthorizedCode string, txCode *TxCode) *PreAuthorizedCodeGrant {
	return &PreAuthorizedCodeGrant{PreAuthorizedCode: preAuthorizedCode, TxCode: txCode}
}

// TxCode ==============================================================================================================

// TxCode describes the transaction code a PreAuthorizedCodeGrant requires
// (OID4VCI §4.1.1) — how it's entered, its length, and guidance for
// obtaining it — not the code itself, which reaches the user out of band.
type TxCode struct {
	InputMode   string `json:"input_mode,omitempty"`
	Length      int    `json:"length,omitempty"`
	Description string `json:"description,omitempty"`
}

// NewTxCode constructs a TxCode of inputMode and length.
func NewTxCode(inputMode string, length int) *TxCode {
	return &TxCode{InputMode: inputMode, Length: length}
}

// Functions -----------------------------------------------------------------------------------------------------------

// ParseCreateCredentialOfferRequest parses a create-credential-offer
// request's query parameters. An absent width or height is
// OfferQrDefaultSize; one that isn't a number is zero, which no QR code
// response type accepts.
func ParseCreateCredentialOfferRequest(values url.Values) *CreateCredentialOfferRequest {
	qrSize := func(name string) int {
		if !values.Has(name) {
			return OfferQrDefaultSize
		}
		size, _ := strconv.Atoi(values.Get(name))
		return size
	}
	return NewCreateCredentialOfferRequest(values.Get("credential_configuration_id"), values.Get("target_user")).
		WithPreAuthorized(values.Get("pre_authorized") == "true").
		WithTxCode(values.Get("tx_code") == "true").
		WithType(values.Get("type")).
		WithQrSize(qrSize("width"), qrSize("height"))
}

// ParseCredentialOfferLink parses a credential offer link —
// openid-credential-offer://?credential_offer_uri=... (OID4VCI §4.1.3) —
// into the CredentialOfferURI it references.
func ParseCredentialOfferLink(link string) (*CredentialOfferURI, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("parse credential offer link: %w", err)
	}
	if u.Scheme != "openid-credential-offer" {
		return nil, fmt.Errorf("parse credential offer link: unsupported scheme %q", u.Scheme)
	}
	offerUri := u.Query().Get("credential_offer_uri")
	i := strings.LastIndex(offerUri, "/")
	if i <= 0 || i == len(offerUri)-1 {
		return nil, fmt.Errorf("parse credential offer link: invalid credential_offer_uri %q", offerUri)
	}
	return NewCredentialOfferURI(offerUri[:i], offerUri[i+1:]), nil
}
