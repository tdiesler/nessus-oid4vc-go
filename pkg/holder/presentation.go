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

// createPresentationRequest asks the verifier at baseUrl, authenticated
// with accessToken, to create a presentation request labelled label for
// query.
func createPresentationRequest(baseUrl, accessToken, label string, query *protocol.DcqlQuery) (*protocol.PresentationRequestCreated, error) {
	data, err := json.Marshal(protocol.NewCreatePresentationRequest(label, query))
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, baseUrl+"/oid4vp/requests", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)

	var created protocol.PresentationRequestCreated
	if err := doJSON(req, http.StatusCreated, &created); err != nil {
		return nil, fmt.Errorf("create presentation request: %w", err)
	}
	return &created, nil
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

// doJSON sends req, requiring wantStatus, and decodes the JSON response
// into out.
func doJSON(req *http.Request, wantStatus int, out any) error {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != wantStatus {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, out)
}

// fetchVerificationResult retrieves the result of the presentation request
// requestId from the verifier at baseUrl, authenticated with accessToken.
func fetchVerificationResult(baseUrl, accessToken, requestId string) (*protocol.VerificationResult, error) {
	req, err := http.NewRequest(http.MethodGet, baseUrl+"/oid4vp/requests/"+requestId, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	var result protocol.VerificationResult
	if err := doJSON(req, http.StatusOK, &result); err != nil {
		return nil, fmt.Errorf("fetch presentation result: %w", err)
	}
	return &result, nil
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
// Mode direct_post.
func postPresentationResponse(responseUri string, response *protocol.PresentationResponse) error {
	values, err := response.ToValues()
	if err != nil {
		return err
	}
	resp, err := http.PostForm(responseUri, values)
	if err != nil {
		return fmt.Errorf("post presentation: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("presentation rejected: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return nil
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
