package oid4vp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/dcql"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

const (

	// requestTTL is how long a presentation request can be answered, and
	// its result retrieved.
	requestTTL = 10 * time.Minute

	// proofMaxAge bounds how old, or how far in the future, a holder
	// binding proof's iat may be.
	proofMaxAge = 5 * time.Minute
)

// signingAlgorithms are the JWS algorithms credentials and holder binding
// proofs are accepted with.
var signingAlgorithms = []jose.SignatureAlgorithm{jose.ES256}

// SessionResolver =====================================================================================================

// SessionResolver resolves a bearer access token to the username and Vault
// token of the session it was issued for.
type SessionResolver interface {
	ResolveSession(accessToken string) (string, *vault.AccessToken, error)
}

// Verifier ============================================================================================================

// Verifier creates OpenID4VP presentation requests for authenticated
// requesting parties, verifies wallets' direct_post responses to them, and
// keeps each request's result for its creator. BaseURL is where its
// response endpoint is served.
type Verifier struct {
	BaseURL  string
	resolver SessionResolver
	trusted  map[string]string
	requests *RequestStore

	mu   sync.Mutex
	jwks map[string]*jose.JSONWebKeySet
}

// NewVerifier constructs a Verifier served at baseUrl, authenticating
// requesting parties through resolver and accepting credentials from
// trustedIssuers.
func NewVerifier(baseUrl string, resolver SessionResolver, trustedIssuers []co.TrustedIssuerConfig) (*Verifier, error) {
	if baseUrl == "" || resolver == nil {
		return nil, fmt.Errorf("oid4vp: a base url and session resolver are required")
	}
	trusted := make(map[string]string, len(trustedIssuers))
	for _, ti := range trustedIssuers {
		trusted[ti.Issuer] = ti.JwksUri
	}
	return &Verifier{
		BaseURL:  baseUrl,
		resolver: resolver,
		trusted:  trusted,
		requests: NewRequestStore(),
		jwks:     map[string]*jose.JSONWebKeySet{},
	}, nil
}

// WithTrustedIssuer adds issuer, its keys published at jwksUri, to the
// issuers v accepts credentials from. Returns v.
func (v *Verifier) WithTrustedIssuer(issuer, jwksUri string) *Verifier {
	v.trusted[issuer] = jwksUri
	return v
}

// ClientId returns v's Client Identifier: its response URI, with the
// redirect_uri Client Identifier Prefix.
func (v *Verifier) ClientId() string {
	return protocol.ClientIdPrefixRedirectUri + v.ResponseUri()
}

// CreateRequest creates a presentation request for query on behalf of
// accessToken's holder, labelled label. Vault decides whether they may:
// their own Vault token must hold "create" on
// vault.PresentationRequestPermissionPath(label).
func (v *Verifier) CreateRequest(accessToken, label string, query *protocol.DcqlQuery) (*RequestState, error) {
	creator, vaultToken, err := v.resolver.ResolveSession(accessToken)
	if err != nil {
		return nil, err
	}
	if label == "" || strings.ContainsAny(label, "/+*") {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "invalid presentation request label %q", label)
	}
	if err := query.Validate(); err != nil {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "%v", err)
	}

	// Ask Vault whether the caller may create this request
	capabilities, err := vault.NewAuthorizationAccessor().Capabilities(vaultToken, vault.PresentationRequestPermissionPath(label))
	if err != nil {
		return nil, err
	}
	if !slices.Contains(capabilities, "create") {
		return nil, protocol.NewErrorResponse(protocol.ErrorInsufficientScope, "not permitted to create a %q presentation request", label)
	}

	// Create the request with a fresh id, nonce, and state
	var id, nonce, state string
	for _, value := range []*string{&id, &nonce, &state} {
		if *value, err = randomValue(); err != nil {
			return nil, err
		}
	}
	request := NewRequestState(id, label, creator, protocol.NewPresentationRequest(v.ResponseUri(), nonce, state, query), requestTTL)
	v.requests.Put(request)
	return request, nil
}

// HandleResponse verifies a wallet's direct_post response to one of v's
// requests, named by its state, which it answers once: each presentation
// must verify against its issuer's trusted keys, be bound to the
// credential's holder key, the request's nonce, and v's Client Identifier,
// and together they must satisfy the request's DCQL query. The outcome is
// recorded as the request's result; a rejection is also returned as an
// invalid_request error.
func (v *Verifier) HandleResponse(response *protocol.PresentationResponse) error {
	request, err := v.requests.Answer(response.State)
	if err != nil {
		return protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "%v", err)
	}

	credentials, err := v.verifyResponse(request.Request, response)
	if err != nil {
		v.requests.SetResult(request, protocol.NewVerificationResult(protocol.VerificationStatusRejected).WithError(err))
		return protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "%v", err)
	}
	v.requests.SetResult(request, protocol.NewVerificationResult(protocol.VerificationStatusVerified).WithCredentials(credentials))
	return nil
}

// ResponseUri returns the URI wallets POST their responses to.
func (v *Verifier) ResponseUri() string {
	return v.BaseURL + "/oid4vp/response"
}

// Result returns the result of the request with requestId to
// accessToken's holder, who must have created it.
func (v *Verifier) Result(accessToken, requestId string) (*protocol.VerificationResult, error) {
	username, _, err := v.resolver.ResolveSession(accessToken)
	if err != nil {
		return nil, err
	}
	request, err := v.requests.ById(requestId)
	if err != nil || request.Creator != username {
		return nil, protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "unknown or expired presentation request %q", requestId)
	}
	return request.Result, nil
}

// Private -------------------------------------------------------------------------------------------------------------

// issuerKeys returns issuer's signing keys, fetched once from its trusted
// JWKS URI; an issuer v doesn't trust has none.
func (v *Verifier) issuerKeys(issuer string) (*jose.JSONWebKeySet, error) {
	jwksUri, ok := v.trusted[issuer]
	if !ok {
		return nil, fmt.Errorf("untrusted issuer %q", issuer)
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if jwks, ok := v.jwks[issuer]; ok {
		return jwks, nil
	}
	jwks, err := co.FetchJWKS(http.DefaultClient, jwksUri)
	if err != nil {
		return nil, fmt.Errorf("fetch keys of issuer %q: %w", issuer, err)
	}
	v.jwks[issuer] = jwks
	return jwks, nil
}

// verifyIssuerSigned verifies jwt's signature with its issuer's trusted
// keys, returning its payload.
func (v *Verifier) verifyIssuerSigned(jwt string) (map[string]any, error) {
	payload, err := unverifiedPayload(jwt)
	if err != nil {
		return nil, err
	}
	issuer, _ := payload["iss"].(string)
	jwks, err := v.issuerKeys(issuer)
	if err != nil {
		return nil, err
	}
	signed, err := jose.ParseSigned(jwt, signingAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("parse credential: %w", err)
	}
	for _, key := range jwks.Keys {
		if _, err := signed.Verify(key.Key); err == nil {
			return payload, nil
		}
	}
	return nil, fmt.Errorf("credential signature doesn't verify with the keys of issuer %q", issuer)
}

// verifyJwtVcPresentation verifies a jwt_vc_json presentation: a VP JWT
// carrying one credential, signed with that credential's cnf key and
// bound to nonce and clientId. Returns the credential and its JWT payload.
func (v *Verifier) verifyJwtVcPresentation(vpJwt, nonce, clientId string) (*dcql.Credential, map[string]any, error) {
	unverified, err := unverifiedPayload(vpJwt)
	if err != nil {
		return nil, nil, err
	}
	var claims protocol.VpJwtClaims
	if err := remarshal(unverified, &claims); err != nil {
		return nil, nil, fmt.Errorf("decode presentation: %w", err)
	}
	if len(claims.Vp.VerifiableCredential) != 1 {
		return nil, nil, fmt.Errorf("presentation must carry exactly one credential")
	}
	vcJwt := claims.Vp.VerifiableCredential[0]

	// The credential, signed by a trusted issuer
	payload, err := v.verifyIssuerSigned(vcJwt)
	if err != nil {
		return nil, nil, err
	}

	// The presentation, signed with its holder key and bound to the request
	if err := verifyHolderSigned(vpJwt, payload, ""); err != nil {
		return nil, nil, err
	}
	if err := checkBinding(claims.Audience, claims.Nonce, claims.IssuedAt, nonce, clientId); err != nil {
		return nil, nil, err
	}

	credential, err := dcql.NewCredential(vcJwt)
	if err != nil {
		return nil, nil, err
	}
	return credential, payload, nil
}

// verifyResponse verifies response's presentations against request,
// returning the verified credentials by credential query id.
func (v *Verifier) verifyResponse(request *protocol.PresentationRequest, response *protocol.PresentationResponse) (map[string]*protocol.VerifiedCredential, error) {
	presented := map[string][]*dcql.Credential{}
	verified := map[string]*protocol.VerifiedCredential{}
	for id, presentations := range response.VpToken {
		if len(presentations) != 1 {
			return nil, fmt.Errorf("credential query %q: expected one presentation, got %d", id, len(presentations))
		}

		var credential *dcql.Credential
		var payload map[string]any
		var err error
		if strings.Contains(presentations[0], "~") {
			credential, payload, err = v.verifySdJwtPresentation(presentations[0], request.Nonce, request.ClientId)
		} else {
			credential, payload, err = v.verifyJwtVcPresentation(presentations[0], request.Nonce, request.ClientId)
		}
		if err != nil {
			return nil, fmt.Errorf("credential query %q: %w", id, err)
		}

		issuer, _ := payload["iss"].(string)
		subject, _ := payload["sub"].(string)
		presented[id] = []*dcql.Credential{credential}
		verified[id] = protocol.NewVerifiedCredential(credential.Format, issuer, subject, credential.Claims)
	}

	if err := dcql.Evaluate(request.DcqlQuery, presented); err != nil {
		return nil, err
	}
	return verified, nil
}

// verifySdJwtPresentation verifies a dc+sd-jwt presentation: an SD-JWT VC
// with a Key Binding JWT signed with the credential's cnf key, bound to
// nonce, clientId, and — via sd_hash — the presented SD-JWT itself.
// Returns the credential and its issuer-signed payload.
func (v *Verifier) verifySdJwtPresentation(presentation, nonce, clientId string) (*dcql.Credential, map[string]any, error) {
	parts := strings.Split(presentation, "~")
	kbJwt := parts[len(parts)-1]
	if !strings.Contains(kbJwt, ".") {
		return nil, nil, fmt.Errorf("presentation has no key binding JWT")
	}
	presentedSdJwt := strings.TrimSuffix(presentation, kbJwt)

	// The credential, signed by a trusted issuer
	payload, err := v.verifyIssuerSigned(parts[0])
	if err != nil {
		return nil, nil, err
	}

	// The key binding, signed with its holder key and bound to the request
	if err := verifyHolderSigned(kbJwt, payload, protocol.KeyBindingJwtType); err != nil {
		return nil, nil, err
	}
	unverified, err := unverifiedPayload(kbJwt)
	if err != nil {
		return nil, nil, err
	}
	var claims protocol.KeyBindingClaims
	if err := remarshal(unverified, &claims); err != nil {
		return nil, nil, fmt.Errorf("decode key binding JWT: %w", err)
	}
	if err := checkBinding(claims.Audience, claims.Nonce, claims.IssuedAt, nonce, clientId); err != nil {
		return nil, nil, err
	}
	if claims.SdHash != SdHash(presentedSdJwt) {
		return nil, nil, fmt.Errorf("key binding JWT's sd_hash doesn't match the presented SD-JWT")
	}

	credential, err := dcql.NewCredential(presentedSdJwt)
	if err != nil {
		return nil, nil, err
	}
	return credential, payload, nil
}

// Functions -----------------------------------------------------------------------------------------------------------

// SdHash returns the sd_hash a Key Binding JWT binds sdJwt with — the
// issuer-signed JWT and disclosures, ending in "~": the base64url SHA-256
// digest of its ASCII bytes.
func SdHash(sdJwt string) string {
	sum := sha256.Sum256([]byte(sdJwt))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// checkBinding checks a holder binding proof's audience, nonce, and iat
// against the request's clientId and nonce.
func checkBinding(audience, nonce string, issuedAt int64, wantNonce, wantAudience string) error {
	if audience != wantAudience {
		return fmt.Errorf("holder binding is for audience %q, not %q", audience, wantAudience)
	}
	if nonce != wantNonce {
		return fmt.Errorf("holder binding nonce doesn't match the request")
	}
	if age := time.Since(time.Unix(issuedAt, 0)); age > proofMaxAge || age < -proofMaxAge {
		return fmt.Errorf("holder binding iat is out of range")
	}
	return nil
}

// remarshal decodes the JSON object from into to.
func remarshal(from map[string]any, to any) error {
	data, err := json.Marshal(from)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, to)
}

// unverifiedPayload decodes a compact JWT's payload without verifying it.
func unverifiedPayload(jwt string) (map[string]any, error) {
	segments := strings.Split(jwt, ".")
	if len(segments) != 3 {
		return nil, fmt.Errorf("malformed JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT payload: %w", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("decode JWT payload: %w", err)
	}
	return payload, nil
}

// verifyHolderSigned verifies that proof — a holder binding JWT, typed
// typ when non-empty — is signed with the holder key the credential
// payload's cnf claim binds.
func verifyHolderSigned(proof string, credentialPayload map[string]any, typ string) error {
	cnf, _ := credentialPayload["cnf"].(map[string]any)
	rawKey, ok := cnf["jwk"]
	if !ok {
		return fmt.Errorf("credential has no cnf holder key")
	}
	data, err := json.Marshal(rawKey)
	if err != nil {
		return err
	}
	var holderKey jose.JSONWebKey
	if err := holderKey.UnmarshalJSON(data); err != nil {
		return fmt.Errorf("decode credential's cnf holder key: %w", err)
	}

	signed, err := jose.ParseSigned(proof, signingAlgorithms)
	if err != nil {
		return fmt.Errorf("parse holder binding JWT: %w", err)
	}
	if typ != "" {
		if got, _ := signed.Signatures[0].Header.ExtraHeaders[jose.HeaderType].(string); got != typ {
			return fmt.Errorf("holder binding JWT has typ %q, not %q", got, typ)
		}
	}
	if _, err := signed.Verify(holderKey.Key); err != nil {
		return fmt.Errorf("holder binding JWT isn't signed with the credential's holder key")
	}
	return nil
}
