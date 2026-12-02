package protocol

import (
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
)

// KeyProofType is the JOSE typ header of an OID4VCI key proof JWT
// (OID4VCI §8.2.1.1).
const KeyProofType = "openid4vci-proof+jwt"

// CredentialRequest ===================================================================================================

// CredentialRequest is an OID4VCI Credential Request (OID4VCI §8.2): the
// credential named either by a credential_identifier (from a Token
// Response's authorization_details) or a credential_configuration_id,
// with the key proof(s) to bind it to.
type CredentialRequest struct {
	CredentialIdentifier      string                  `json:"credential_identifier,omitempty"`
	CredentialConfigurationId string                  `json:"credential_configuration_id,omitempty"`
	Proofs                    CredentialRequestProofs `json:"proofs"`
}

// NewCredentialRequest constructs a CredentialRequest for
// credentialIdentifier, proven by the JWT key proof proofJwt.
func NewCredentialRequest(credentialIdentifier, proofJwt string) CredentialRequest {
	return CredentialRequest{
		CredentialIdentifier: credentialIdentifier,
		Proofs:               NewCredentialRequestProofs(proofJwt),
	}
}

// CredentialRequestProofs =============================================================================================

// CredentialRequestProofs is a CredentialRequest's proofs object (OID4VCI
// §8.2), keyed by proof type; only "jwt" proofs are supported.
type CredentialRequestProofs struct {
	Jwt []string `json:"jwt"`
}

// NewCredentialRequestProofs constructs a CredentialRequestProofs of the
// JWT key proofs jwts.
func NewCredentialRequestProofs(jwts ...string) CredentialRequestProofs {
	return CredentialRequestProofs{Jwt: jwts}
}

// CredentialResponse ==================================================================================================

// CredentialResponse is an OID4VCI Credential Response (OID4VCI §8.3) for
// immediately issued credentials.
type CredentialResponse struct {
	Credentials []IssuedCredential `json:"credentials"`
}

// NewCredentialResponse constructs a CredentialResponse carrying
// credentials.
func NewCredentialResponse(credentials ...string) CredentialResponse {
	issued := make([]IssuedCredential, len(credentials))
	for i, credential := range credentials {
		issued[i] = NewIssuedCredential(credential)
	}
	return CredentialResponse{Credentials: issued}
}

// IssuedCredential ====================================================================================================

// IssuedCredential is one entry of a CredentialResponse's credentials
// array (OID4VCI §8.3): an issued credential, in its format's encoding.
type IssuedCredential struct {
	Credential string `json:"credential"`
}

// NewIssuedCredential constructs an IssuedCredential carrying credential.
func NewIssuedCredential(credential string) IssuedCredential {
	return IssuedCredential{Credential: credential}
}

// KeyProofClaims ======================================================================================================

// KeyProofClaims is the claim set of an OID4VCI key proof JWT (OID4VCI
// §8.2.1.1): iss is the client_id — omitted for an anonymous
// pre-authorized_code session (OID4VCI Appendix F.1) — aud the credential
// issuer, iat its issuance time, and nonce the c_nonce it binds to.
type KeyProofClaims struct {
	jwt.Claims
	Nonce string `json:"nonce,omitempty"`
}

// NewKeyProofClaims constructs KeyProofClaims issued now by clientId (empty
// for an anonymous session), audienced to credentialIssuer, binding nonce.
func NewKeyProofClaims(clientId, credentialIssuer, nonce string) KeyProofClaims {
	return KeyProofClaims{
		Claims: jwt.Claims{
			Issuer:   clientId,
			Audience: jwt.Audience{credentialIssuer},
			IssuedAt: jwt.NewNumericDate(time.Now()),
		},
		Nonce: nonce,
	}
}
