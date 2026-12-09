package dcql

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// Credential ==========================================================================================================

// Credential is a dc+sd-jwt or jwt_vc_json credential decoded for DCQL
// evaluation, without verifying its signature: its Format, its type — Vct
// for an SD-JWT VC, Types for a W3C Verifiable Credential — and Claims, the
// root claims path pointers resolve against (OpenID4VP 1.0 §7): an SD-JWT
// VC's payload with its disclosed claims applied, or a jwt_vc_json
// credential's Verifiable Credential object (its JWT's "vc" claim).
type Credential struct {
	Raw    string
	Format string
	Vct    string
	Types  []string
	Claims map[string]any

	// issuerJwt and disclosures (claim name to encoded disclosure) are an
	// SD-JWT VC's parts.
	issuerJwt   string
	disclosures map[string]string
}

// NewCredential decodes raw, an SD-JWT VC (its issuer-signed JWT followed
// by "~"-separated disclosures) or a jwt_vc_json credential (a JWT with a
// "vc" claim). An SD-JWT VC's disclosures whose digest its payload's "_sd"
// claim doesn't list are ignored.
func NewCredential(raw string) (*Credential, error) {
	if strings.Contains(raw, "~") {
		return newSdJwtCredential(raw)
	}
	return newJwtVcCredential(raw)
}

// DisclosableClaims returns the names of the claims c — an SD-JWT VC —
// can disclose selectively, sorted; none for a jwt_vc_json credential.
func (c *Credential) DisclosableClaims() []string {
	names := make([]string, 0, len(c.disclosures))
	for name := range c.disclosures {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Disclose returns c in the form presenting the claims at claimPaths: for
// an SD-JWT VC, its issuer-signed JWT with only the disclosures of those
// claims — named by each path's first component — and no key binding JWT;
// a jwt_vc_json credential as is, since it discloses all of its claims.
func (c *Credential) Disclose(claimPaths [][]any) string {
	if c.Format != protocol.FormatDcSdJwt {
		return c.Raw
	}

	// Keep the disclosures the paths name, in a stable order
	var names []string
	for _, path := range claimPaths {
		if name, ok := path[0].(string); ok && c.disclosures[name] != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	var b strings.Builder
	b.WriteString(c.issuerJwt)
	for _, name := range names {
		b.WriteString("~")
		b.WriteString(c.disclosures[name])
	}
	b.WriteString("~")
	return b.String()
}

// Functions -----------------------------------------------------------------------------------------------------------

// decodeJwtPayload decodes a compact JWT's payload into a JSON object.
func decodeJwtPayload(jwt string) (map[string]any, error) {
	segments := strings.Split(jwt, ".")
	if len(segments) != 3 {
		return nil, fmt.Errorf("dcql: decode credential: expected 3 JWT segments, got %d", len(segments))
	}
	raw, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return nil, fmt.Errorf("dcql: decode credential payload: %w", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("dcql: decode credential payload: %w", err)
	}
	return payload, nil
}

// newJwtVcCredential decodes a jwt_vc_json credential.
func newJwtVcCredential(raw string) (*Credential, error) {
	payload, err := decodeJwtPayload(raw)
	if err != nil {
		return nil, err
	}
	vc, ok := payload["vc"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("dcql: decode credential: no vc claim")
	}

	var types []string
	rawTypes, _ := vc["type"].([]any)
	for _, t := range rawTypes {
		if s, ok := t.(string); ok {
			types = append(types, s)
		}
	}
	return &Credential{Raw: raw, Format: protocol.FormatJwtVcJson, Types: types, Claims: vc}, nil
}

// newSdJwtCredential decodes an SD-JWT VC, applying the disclosures its
// payload's "_sd" digests list to the payload's top level.
func newSdJwtCredential(raw string) (*Credential, error) {
	parts := strings.Split(raw, "~")
	payload, err := decodeJwtPayload(parts[0])
	if err != nil {
		return nil, err
	}

	// Collect the digests the issuer committed to
	digests := map[string]bool{}
	rawDigests, _ := payload["_sd"].([]any)
	for _, d := range rawDigests {
		if s, ok := d.(string); ok {
			digests[s] = true
		}
	}

	// Apply the committed [salt, name, value] disclosures
	claims := map[string]any{}
	for name, value := range payload {
		if name != "_sd" && name != "_sd_alg" {
			claims[name] = value
		}
	}
	disclosures := map[string]string{}
	for _, encoded := range parts[1:] {
		if encoded == "" || strings.Contains(encoded, ".") {
			continue
		}
		sum := sha256.Sum256([]byte(encoded))
		if !digests[base64.RawURLEncoding.EncodeToString(sum[:])] {
			continue
		}
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("dcql: decode disclosure: %w", err)
		}
		var arr []any
		if err := json.Unmarshal(decoded, &arr); err != nil {
			return nil, fmt.Errorf("dcql: decode disclosure: %w", err)
		}
		if len(arr) != 3 {
			continue
		}
		name, ok := arr[1].(string)
		if !ok {
			continue
		}
		claims[name] = arr[2]
		disclosures[name] = encoded
	}

	vct, _ := payload["vct"].(string)
	return &Credential{Raw: raw, Format: protocol.FormatDcSdJwt, Vct: vct, Claims: claims, issuerJwt: parts[0], disclosures: disclosures}, nil
}
