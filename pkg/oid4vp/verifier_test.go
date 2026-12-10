package oid4vp

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jose-util/generator"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/jwtvc"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/sdjwt"
)

// TestNewVerifier checks a Verifier's Client Identifier is its leaf
// certificate's x509_hash, and that a certificate chain whose leaf
// doesn't certify the signer's key is refused.
func TestNewVerifier(t *testing.T) {
	query := protocol.NewDcqlQuery(protocol.NewCredentialQuery("passport", protocol.FormatDcSdJwt))
	signer, chain, err := NewTestCertificateChain("verifier.test")
	require.NoError(t, err)
	verifier, err := NewVerifier("https://verifier.test/r", query, signer, chain)
	require.NoError(t, err)
	require.Equal(t, protocol.X509HashClientId(chain[0]), verifier.ClientId())
	require.True(t, strings.HasPrefix(verifier.ClientId(), protocol.ClientIdPrefixX509Hash))

	otherSigner, _, err := NewTestCertificateChain("other.test")
	require.NoError(t, err)
	_, err = NewVerifier("https://verifier.test/r", query, otherSigner, chain)
	require.ErrorContains(t, err, "doesn't certify the signer's key")
}

// TestVerifyResponse checks presentation verification end to end, without
// Vault: an SD-JWT VC with a key binding JWT and a jwt_vc_json VP JWT,
// both bound to the holder key, the request's nonce, and the verifier's
// Client Identifier, verify against their trusted issuer and satisfy the
// DCQL query, yielding the disclosed claims and the subject.
func TestVerifyResponse(t *testing.T) {
	f := newFixture(t)

	credentials, err := f.verifier.verifyResponse(f.request, f.response(t, map[string]string{
		"passport":     f.sdPresentation(t, f.sdCredential, f.holderKey, f.request.ClientId, f.request.Nonce, time.Now()),
		"passport_jwt": f.vpPresentation(t, f.jwtCredential, f.holderKey, f.request.ClientId, f.request.Nonce),
	}))
	require.NoError(t, err)
	require.Equal(t, "alice", credentials["passport"].Subject)
	require.Equal(t, f.issuer, credentials["passport"].Issuer)
	require.Equal(t, "Alice", credentials["passport"].Claims["firstName"])
	require.NotContains(t, credentials["passport"].Claims, "email", "only the requested claims are disclosed")
	subject := credentials["passport_jwt"].Claims["credentialSubject"].(map[string]any)
	require.Equal(t, "Wonderland", subject["familyName"])
}

// TestVerifyResponseRejections checks every presentation check rejects
// what it guards against: a credential of the wrong type, a withheld
// requested claim, a tampered disclosure, a presentation without key
// binding, one signed with a foreign key, one bound to another nonce or
// audience, a stale key binding, and a credential from an untrusted issuer.
func TestVerifyResponseRejections(t *testing.T) {
	f := newFixture(t)
	_, foreignKey, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)
	foreign := jose.JSONWebKey{Key: foreignKey, Algorithm: string(jose.ES256)}
	jwtOk := f.vpPresentation(t, f.jwtCredential, f.holderKey, f.request.ClientId, f.request.Nonce)
	sdOk := f.sdPresentation(t, f.sdCredential, f.holderKey, f.request.ClientId, f.request.Nonce, time.Now())

	// A tampered disclosure: the payload's _sd doesn't commit to it, so it
	// isn't applied, and the requested claim counts as withheld
	issuerJwt, email := strings.Split(f.sdCredential, "~")[0], disclosureNamed(t, f.sdCredential, "email")
	withheld := strings.Join([]string{issuerJwt, email, ""}, "~")
	tamperedDisclosure := strings.Join([]string{issuerJwt, encodeDisclosure(t, "firstName", "Mallory"), email, ""}, "~")

	untrusted := newTestIssuer(t, "https://untrusted.test")
	untrustedCredential := untrusted.sdJwt(t, f.holderKey)

	for _, c := range []struct {
		name         string
		presentation map[string]string
		wantError    string
	}{
		{name: "wrong type", presentation: map[string]string{"passport": f.sdPresentation(t, f.ticketCredential, f.holderKey, f.request.ClientId, f.request.Nonce, time.Now()), "passport_jwt": jwtOk}, wantError: `does not match credential query "passport"`},
		{name: "withheld claim", presentation: map[string]string{"passport": f.sdPresentationOf(t, withheld, f.holderKey, f.request.ClientId, f.request.Nonce), "passport_jwt": jwtOk}, wantError: `does not match credential query "passport"`},
		{name: "tampered disclosure", presentation: map[string]string{"passport": f.sdPresentationOf(t, tamperedDisclosure, f.holderKey, f.request.ClientId, f.request.Nonce), "passport_jwt": jwtOk}, wantError: `does not match credential query "passport"`},
		{name: "no key binding", presentation: map[string]string{"passport": f.sdCredential, "passport_jwt": jwtOk}, wantError: "no key binding JWT"},
		{name: "foreign holder key", presentation: map[string]string{"passport": f.sdPresentation(t, f.sdCredential, foreign, f.request.ClientId, f.request.Nonce, time.Now()), "passport_jwt": jwtOk}, wantError: "isn't signed with the credential's holder key"},
		{name: "foreign holder key jwt", presentation: map[string]string{"passport": sdOk, "passport_jwt": f.vpPresentation(t, f.jwtCredential, foreign, f.request.ClientId, f.request.Nonce)}, wantError: "isn't signed with the credential's holder key"},
		{name: "wrong nonce", presentation: map[string]string{"passport": f.sdPresentation(t, f.sdCredential, f.holderKey, f.request.ClientId, "other-nonce", time.Now()), "passport_jwt": jwtOk}, wantError: "nonce doesn't match"},
		{name: "wrong audience", presentation: map[string]string{"passport": sdOk, "passport_jwt": f.vpPresentation(t, f.jwtCredential, f.holderKey, "x509_hash:other", f.request.Nonce)}, wantError: "holder binding is for audience"},
		{name: "stale key binding", presentation: map[string]string{"passport": f.sdPresentation(t, f.sdCredential, f.holderKey, f.request.ClientId, f.request.Nonce, time.Now().Add(-time.Hour)), "passport_jwt": jwtOk}, wantError: "iat is out of range"},
		{name: "untrusted issuer", presentation: map[string]string{"passport": f.sdPresentationOf(t, untrustedCredential, f.holderKey, f.request.ClientId, f.request.Nonce), "passport_jwt": jwtOk}, wantError: `untrusted issuer "https://untrusted.test"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := f.verifier.verifyResponse(f.request, f.response(t, c.presentation))
			require.ErrorContains(t, err, c.wantError)
		})
	}
}

// Private -------------------------------------------------------------------------------------------------------------

// fixture is a verifier trusting one test issuer, a holder key, credentials
// that issuer issued bound to it, and a presentation request for them.
type fixture struct {
	verifier         *Verifier
	issuer           string
	holderKey        jose.JSONWebKey
	sdCredential     string
	jwtCredential    string
	ticketCredential string
	request          *protocol.PresentationRequest
}

// newFixture builds a fixture.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	issuer := newTestIssuer(t, "")
	_, holderPriv, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)
	holderKey := jose.JSONWebKey{Key: holderPriv, Algorithm: string(jose.ES256)}

	query := protocol.NewDcqlQuery(
		protocol.NewCredentialQuery("passport", protocol.FormatDcSdJwt).WithVctValues("NaturalPerson").
			WithClaims(protocol.NewClaimsQuery("firstName")),
		protocol.NewCredentialQuery("passport_jwt", protocol.FormatJwtVcJson).WithTypeValues([]string{"NaturalPerson"}).
			WithClaims(protocol.NewClaimsQuery("credentialSubject", "familyName")),
	)
	signer, chain, err := NewTestCertificateChain("verifier.test")
	require.NoError(t, err)
	verifier, err := NewVerifier("https://verifier.test/checkin/response", query, signer, chain)
	require.NoError(t, err)
	verifier.WithTrustedIssuer(issuer.id, issuer.jwksUri)
	return &fixture{
		verifier:         verifier,
		issuer:           issuer.id,
		holderKey:        holderKey,
		sdCredential:     issuer.sdJwt(t, holderKey),
		jwtCredential:    issuer.jwtVc(t, holderKey),
		ticketCredential: issuer.ticket(t, holderKey),
		request:          protocol.NewPresentationRequest(verifier.ClientId(), verifier.ResponseUri, "request-nonce", "request-state", query),
	}
}

// response wraps presentations by credential query id as a response to
// f.request.
func (f *fixture) response(t *testing.T, presentations map[string]string) *protocol.PresentationResponse {
	t.Helper()
	vpToken := map[string][]string{}
	for id, presentation := range presentations {
		vpToken[id] = []string{presentation}
	}
	return protocol.NewPresentationResponse(vpToken, f.request.State)
}

// sdPresentation presents sdJwt disclosing only firstName, with a key
// binding JWT signed with key for audience and nonce, issued at iat.
func (f *fixture) sdPresentation(t *testing.T, sdJwt string, key jose.JSONWebKey, audience, nonce string, iat time.Time) string {
	t.Helper()
	parts := strings.Split(sdJwt, "~")
	disclosed := []string{parts[0]}
	for _, d := range parts[1 : len(parts)-1] {
		if strings.Contains(decodeSegment(t, d), `"firstName"`) {
			disclosed = append(disclosed, d)
		}
	}
	presented := strings.Join(append(disclosed, ""), "~")
	return presented + signJWT(t, key, protocol.KeyBindingJwtType, protocol.NewKeyBindingClaims(iat.Unix(), audience, nonce, SdHash(presented)))
}

// sdPresentationOf presents the SD-JWT presented as is, with a key binding
// JWT signed with key for audience and nonce.
func (f *fixture) sdPresentationOf(t *testing.T, presented string, key jose.JSONWebKey, audience, nonce string) string {
	t.Helper()
	return presented + signJWT(t, key, protocol.KeyBindingJwtType, protocol.NewKeyBindingClaims(time.Now().Unix(), audience, nonce, SdHash(presented)))
}

// vpPresentation presents vcJwt in a VP JWT signed with key for audience
// and nonce.
func (f *fixture) vpPresentation(t *testing.T, vcJwt string, key jose.JSONWebKey, audience, nonce string) string {
	t.Helper()
	return signJWT(t, key, "JWT", protocol.NewVpJwtClaims(time.Now().Unix(), audience, nonce, vcJwt))
}

// testIssuer is a credential issuer with a local signing key, its JWKS
// served by an httptest server.
type testIssuer struct {
	id         string
	jwksUri    string
	signingKey jose.SigningKey
}

// newTestIssuer starts a testIssuer identified by id — or, when empty, its
// server's URL.
func newTestIssuer(t *testing.T, id string) *testIssuer {
	t.Helper()
	pub, priv, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: "k1", Algorithm: string(jose.ES256), Use: "sig"}}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	t.Cleanup(server.Close)
	if id == "" {
		id = server.URL
	}
	return &testIssuer{id: id, jwksUri: server.URL + "/jwks.json", signingKey: jose.SigningKey{Algorithm: jose.ES256, Key: priv}}
}

// jwtVc issues a jwt_vc_json NaturalPerson credential bound to holderKey.
func (i *testIssuer) jwtVc(t *testing.T, holderKey jose.JSONWebKey) string {
	t.Helper()
	b, err := jwtvc.NewBuilder("NaturalPerson", i.signingKey)
	require.NoError(t, err)
	vc, err := b.WithIssuer(i.id).WithSubject("alice").WithHolderBinding(holderKey.Public()).
		WithClaim("firstName", "Alice").WithClaim("familyName", "Wonderland").Build()
	require.NoError(t, err)
	return vc
}

// sdJwt issues a dc+sd-jwt NaturalPerson credential bound to holderKey.
func (i *testIssuer) sdJwt(t *testing.T, holderKey jose.JSONWebKey) string {
	t.Helper()
	b, err := sdjwt.NewBuilder("NaturalPerson", i.signingKey)
	require.NoError(t, err)
	vc, err := b.WithIssuer(i.id).WithSubject("alice").WithHolderBinding(holderKey.Public()).
		WithDisclosableClaim("firstName", "Alice").WithDisclosableClaim("email", "alice@email.com").Build()
	require.NoError(t, err)
	return vc
}

// ticket issues a dc+sd-jwt AirlineTicket credential bound to holderKey.
func (i *testIssuer) ticket(t *testing.T, holderKey jose.JSONWebKey) string {
	t.Helper()
	b, err := sdjwt.NewBuilder("AirlineTicket", i.signingKey)
	require.NoError(t, err)
	vc, err := b.WithIssuer(i.id).WithSubject("alice").WithHolderBinding(holderKey.Public()).
		WithDisclosableClaim("firstName", "Alice").Build()
	require.NoError(t, err)
	return vc
}

// decodeSegment base64url-decodes segment to a string.
func decodeSegment(t *testing.T, segment string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	require.NoError(t, err)
	return string(raw)
}

// disclosureNamed returns sdJwt's encoded disclosure of the claim name.
func disclosureNamed(t *testing.T, sdJwt, name string) string {
	t.Helper()
	parts := strings.Split(sdJwt, "~")
	for _, d := range parts[1 : len(parts)-1] {
		if strings.Contains(decodeSegment(t, d), `"`+name+`"`) {
			return d
		}
	}
	t.Fatalf("no disclosure of %q", name)
	return ""
}

// encodeDisclosure builds a base64url [salt, name, value] disclosure.
func encodeDisclosure(t *testing.T, name, value string) string {
	t.Helper()
	data, err := json.Marshal([]any{"salt", name, value})
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(data)
}

// signJWT signs claims as a JWT typed typ with key.
func signJWT(t *testing.T, key jose.JSONWebKey, typ string, claims any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key.Key}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	require.NoError(t, err)
	signed, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return signed
}
