package holder

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/dcql"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// PresentationSummary =================================================================================================

// PresentationSummary is what Wallet.Present did: the Verifier (its
// Client Identifier) and the DcqlQuery it asked to satisfy, the Presented
// credentials by credential query, in query id order, the credential Offer
// the verifier answered with, if any, and whether a boarding gate verifier
// decided to Board.
type PresentationSummary struct {
	Verifier  string
	DcqlQuery *protocol.DcqlQuery
	Presented []PresentedCredential
	Offer     *protocol.CredentialOfferURI
	Board     bool
}

// NewPresentationSummary constructs a PresentationSummary.
func NewPresentationSummary(verifier string, query *protocol.DcqlQuery, presented []PresentedCredential) *PresentationSummary {
	return &PresentationSummary{Verifier: verifier, DcqlQuery: query, Presented: presented}
}

// PresentedCredential =================================================================================================

// PresentedCredential is one credential Wallet.Present presented: the
// credential QueryId it answered, the CredentialId it's held under, its
// Format, the Disclosed claims (dot-joined claim paths), and — for an
// SD-JWT VC — the selectively disclosable claims Withheld; Full reports a
// credential presented whole, as a jwt_vc_json credential is.
type PresentedCredential struct {
	QueryId      string
	CredentialId string
	Format       string
	Disclosed    []string
	Withheld     []string
	Full         bool
}

// NewPresentedCredential describes selection's credential, held as
// credentialId, presented for queryId.
func NewPresentedCredential(queryId, credentialId string, selection *dcql.Selection) PresentedCredential {
	presented := PresentedCredential{
		QueryId:      queryId,
		CredentialId: credentialId,
		Format:       selection.Credential.Format,
		Full:         selection.Credential.Format != protocol.FormatDcSdJwt,
	}
	disclosed := map[string]bool{}
	for _, path := range selection.ClaimPaths {
		components := make([]string, len(path))
		for i, component := range path {
			components[i] = fmt.Sprint(component)
		}
		presented.Disclosed = append(presented.Disclosed, strings.Join(components, "."))
		disclosed[components[0]] = true
	}
	for _, name := range selection.Credential.DisclosableClaims() {
		if !disclosed[name] {
			presented.Withheld = append(presented.Withheld, name)
		}
	}
	return presented
}

// Functions -----------------------------------------------------------------------------------------------------------

// buildPresentation builds the presentation of selection's credential to
// the Verifier clientId for nonce, signed with holderKey: for an SD-JWT
// VC, its selected disclosures with a Key Binding JWT; for a jwt_vc_json
// credential, a VP JWT carrying it.
func buildPresentation(selection *dcql.Selection, holderKey jose.JSONWebKey, clientId, nonce string) (string, error) {
	now := time.Now().Unix()

	if selection.Credential.Format == protocol.FormatDcSdJwt {
		sdJwt := selection.Presentation()
		kbJwt, err := signHolderJWT(holderKey, protocol.KeyBindingJwtType, protocol.NewKeyBindingClaims(now, clientId, nonce, sdHash(sdJwt)))
		if err != nil {
			return "", err
		}
		return sdJwt + kbJwt, nil
	}
	return signHolderJWT(holderKey, "JWT", protocol.NewVpJwtClaims(now, clientId, nonce, selection.Credential.Raw))
}

// decodeJSONSegment base64url-decodes a JWT segment into a JSON object.
func decodeJSONSegment(segment string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// holderKeyFor returns, among keys, the one credential's cnf claim binds
// it to.
func holderKeyFor(credential *dcql.Credential, keys []jose.JSONWebKey) (jose.JSONWebKey, error) {
	payload, err := decodeJSONSegment(strings.Split(strings.Split(credential.Raw, "~")[0], ".")[1])
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	cnf, _ := payload["cnf"].(map[string]any)
	data, err := json.Marshal(cnf["jwk"])
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	var bound jose.JSONWebKey
	if err := bound.UnmarshalJSON(data); err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("credential has no cnf holder key: %w", err)
	}
	want, err := bound.Thumbprint(crypto.SHA256)
	if err != nil {
		return jose.JSONWebKey{}, err
	}

	for _, key := range keys {
		public := key.Public()
		got, err := public.Thumbprint(crypto.SHA256)
		if err == nil && bytes.Equal(got, want) {
			return key, nil
		}
	}
	return jose.JSONWebKey{}, fmt.Errorf("no holder key matches the credential's cnf key")
}

// postPresentationResponse POSTs response to responseUri with Response
// Mode direct_post, returning the Verifier's answer.
func postPresentationResponse(responseUri string, response *protocol.PresentationResponse) (*protocol.DirectPostResponse, error) {
	values, err := response.ToValues()
	if err != nil {
		return nil, err
	}
	resp, err := http.PostForm(responseUri, values)
	if err != nil {
		return nil, fmt.Errorf("post presentation: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("presentation rejected: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var answer protocol.DirectPostResponse
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, fmt.Errorf("decode verifier response: %w", err)
	}
	return &answer, nil
}

// resolvePresentationRequest returns the openid4vp:// presentation request
// requestUrl names: requestUrl itself, or — for an http(s) URL, a
// verifier's request endpoint — the fresh request it redirects to.
func resolvePresentationRequest(requestUrl string) (string, error) {
	if !strings.HasPrefix(requestUrl, "http://") && !strings.HasPrefix(requestUrl, "https://") {
		return requestUrl, nil
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(requestUrl)
	if err != nil {
		return "", fmt.Errorf("fetch presentation request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	location := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther || location == "" {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("fetch presentation request: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return location, nil
}

// sdHash returns the sd_hash a Key Binding JWT binds sdJwt with: the
// base64url SHA-256 digest of its ASCII bytes.
func sdHash(sdJwt string) string {
	sum := sha256.Sum256([]byte(sdJwt))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// signHolderJWT signs claims as a JWT typed typ with holderKey.
func signHolderJWT(holderKey jose.JSONWebKey, typ string, claims any) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: holderKey.Key}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		return "", fmt.Errorf("build holder signer: %w", err)
	}
	signed, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("sign holder JWT: %w", err)
	}
	return signed, nil
}
