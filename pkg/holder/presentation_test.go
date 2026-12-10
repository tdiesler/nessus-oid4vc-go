package holder

import (
	"crypto/x509"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vp"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// TestVerifyPresentationRequest checks a verifier's signed request
// verifies against the CA that certifies it, yielding its parameters and
// the verifier's certificate, and that verification rejects an untrusted
// certificate, a tampered Request Object, a wrong typ, a client_id
// differing from the URL's or not the certificate's x509_hash, and an
// unsigned redirect_uri request.
func TestVerifyPresentationRequest(t *testing.T) {
	query := protocol.NewDcqlQuery(protocol.NewCredentialQuery("passport", protocol.FormatDcSdJwt))
	signer, chain, err := oid4vp.NewTestCertificateChain("verifier.test")
	require.NoError(t, err)
	verifier, err := oid4vp.NewVerifier("https://verifier.test/r", query, signer, chain)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(chain[len(chain)-1])

	request, err := verifier.CreateRequest()
	require.NoError(t, err)
	requestUrl, err := verifier.RequestUrl(request.Request)
	require.NoError(t, err)
	verified, leaf, err := verifyPresentationRequest(requestUrl, roots)
	require.NoError(t, err)
	require.Equal(t, request.Request, verified)
	require.Equal(t, "verifier.test", leaf.Subject.CommonName)

	// Rejections
	_, otherChain, err := oid4vp.NewTestCertificateChain("other.test")
	require.NoError(t, err)
	otherRoots := x509.NewCertPool()
	otherRoots.AddCert(otherChain[len(otherChain)-1])

	_, requestObject, err := protocol.ParsePresentationRequestUrl(requestUrl)
	require.NoError(t, err)
	parts := strings.Split(requestObject, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"nonce":"other"}`))
	tampered := protocol.NewPresentationRequest(verifier.ClientId(), "", "", "", nil).ToRequestUrl(strings.Join(parts, "."))

	foreignClientId := protocol.NewPresentationRequest("x509_hash:other", verifier.ResponseUri, "n", "s", query)
	unsigned := "openid4vp://?" + url.Values{"client_id": {"redirect_uri:https://verifier.test/r"}, "response_uri": {"https://verifier.test/r"}}.Encode()

	for _, c := range []struct {
		name       string
		requestUrl string
		roots      *x509.CertPool
		wantError  string
	}{
		{name: "untrusted certificate", requestUrl: requestUrl, roots: otherRoots, wantError: "untrusted verifier certificate"},
		{name: "tampered request object", requestUrl: tampered, roots: roots, wantError: "request object signature"},
		{name: "wrong typ", requestUrl: signRequest(t, signer, chain, "JWT", request.Request), roots: roots, wantError: `typ "JWT"`},
		{name: "client_id differs from the url's", requestUrl: strings.Replace(requestUrl, url.QueryEscape(verifier.ClientId()), "x509_hash%3Aother", 1), roots: roots, wantError: "isn't the request's"},
		{name: "client_id not the certificate's", requestUrl: signRequest(t, signer, chain, protocol.RequestObjectType, foreignClientId), roots: roots, wantError: "isn't the verifier certificate's"},
		{name: "unsigned", requestUrl: unsigned, roots: roots, wantError: "client_id and request are required"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := verifyPresentationRequest(c.requestUrl, c.roots)
			require.ErrorContains(t, err, c.wantError)
		})
	}
}

// Private -------------------------------------------------------------------------------------------------------------

// signRequest signs request as a Request Object typed typ with signer,
// carrying chain, and renders its openid4vp:// URI.
func signRequest(t *testing.T, signer jose.OpaqueSigner, chain []*x509.Certificate, typ string, request *protocol.PresentationRequest) string {
	t.Helper()
	x5c := make([]string, len(chain))
	for i, cert := range chain {
		x5c[i] = base64.StdEncoding.EncodeToString(cert.Raw)
	}
	options := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("x5c", x5c)
	jwsSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signer}, options)
	require.NoError(t, err)
	requestObject, err := jwt.Signed(jwsSigner).Claims(request).Serialize()
	require.NoError(t, err)
	return request.ToRequestUrl(requestObject)
}
