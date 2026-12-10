package cmd

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vci"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vp"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

// TestVpPresent drives a wallet-initiated OpenID4VP presentation through
// the CLI against a verifier service trusting the vault issuer: alice
// obtains her natural_person credentials in both formats and presents them
// to the service's request endpoint with vp present; the service receives
// verified credentials with only the requested claims and alice as their
// subject, and answers with a pre-authorized credential offer it creates
// through the issuer's native API with max's Vault token, which lands in
// alice's wallet and redeems.
func TestVpPresent(t *testing.T) {
	iss := holder.IssuerVault

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()
	clearOffers(t, iss)

	// Alice obtains her credentials
	key := NewKeyCreateOpts()
	key.Issuer = iss
	key.User = co.UserAlice
	require.NoError(t, key.Run())
	login := NewLoginOpts()
	login.Issuer = iss
	login.User = co.UserAlice
	login.Password = co.UserPassword
	login.Scope = "natural_person"
	require.NoError(t, login.Run())
	for _, identifier := range []string{"natural_person_sd_0000", "natural_person_jwt_0000"} {
		get := NewVcGetOpts()
		get.Issuer = iss
		get.User = co.UserAlice
		get.CredentialIdentifier = identifier
		require.NoError(t, get.Run())
	}

	// A verifier service asking for both, answering with an offer
	verified := startTestVerifier(t)

	// Alice presents, receiving the offer
	present := NewVpPresentOpts()
	present.Issuer = iss
	present.User = co.UserAlice
	present.RequestUri = verified.requestUrl
	require.NoError(t, present.Run())

	credentials := <-verified.credentials
	require.Equal(t, co.UserAlice, credentials["passport"].Subject)
	require.Equal(t, "Alice", credentials["passport"].Claims["firstName"])
	require.NotContains(t, credentials["passport"].Claims, "email", "only the requested claims are disclosed")
	subject := credentials["passport_jwt"].Claims["credentialSubject"].(map[string]any)
	require.Equal(t, "alice@email.com", subject["email"])

	// The offer redeems
	conn := aliceConnection(t, iss)
	require.Len(t, conn.CredentialOfferURIs, 1)
	fetch := NewOfferGetOpts()
	fetch.Issuer = iss
	require.NoError(t, fetch.Run())
	redeem := NewVcRedeemOpts()
	redeem.Issuer = iss
	redeem.FromOffer = true
	require.NoError(t, redeem.Run())
	require.NotEmpty(t, aliceConnection(t, iss).Credentials["natural_person_jwt_0000"])
}

// Private ---------------------------------------------------------------------------------------------------------------

// testVerifier is a verifier service started for a test: the request
// endpoint wallets present to, and the verified credentials it received.
type testVerifier struct {
	requestUrl  string
	credentials chan map[string]*oid4vp.VerifiedCredential
}

// startTestVerifier starts a verifier service signing its requests with
// the check-in desk's Vault Transit key and trusting the test issuer,
// requesting alice's natural_person names (dc+sd-jwt) and email
// (jwt_vc_json), and answering a verified presentation with a
// pre-authorized natural_person_jwt offer for its subject, created through
// the issuer's native API with max's Vault token.
func startTestVerifier(t *testing.T) *testVerifier {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	query := protocol.NewDcqlQuery(
		protocol.NewCredentialQuery("passport", protocol.FormatDcSdJwt).WithVctValues("NaturalPerson").
			WithClaims(protocol.NewClaimsQuery("firstName"), protocol.NewClaimsQuery("familyName")),
		protocol.NewCredentialQuery("passport_jwt", protocol.FormatJwtVcJson).WithTypeValues([]string{"NaturalPerson"}).
			WithClaims(protocol.NewClaimsQuery("credentialSubject", "email")),
	)
	signer, err := vault.NewTransitSigner("oid4vc-checkin")
	require.NoError(t, err)
	chain, err := vault.NewTransitAccessor().CertificateChain("oid4vc-checkin")
	require.NoError(t, err)
	verifier, err := oid4vp.NewVerifier(server.URL+"/checkin/response", query, signer, chain)
	require.NoError(t, err)
	verifier.WithTrustedIssuer(testIssuer.Issuer, testIssuer.BaseURL+"/jwks.json")

	maxVaultToken, err := vault.UserpassLogin(co.UserMax, co.UserPassword)
	require.NoError(t, err)
	tv := &testVerifier{requestUrl: server.URL + "/checkin", credentials: make(chan map[string]*oid4vp.VerifiedCredential, 1)}
	require.NoError(t, oid4vp.RegisterHandlers(mux, "/checkin", verifier, func(credentials map[string]*oid4vp.VerifiedCredential) (*protocol.DirectPostResponse, error) {
		tv.credentials <- credentials
		req := co.NewHttpGetRequest(testIssuer.BaseURL + "/protocol/oid4vc/create-credential-offer")
		req.Params = protocol.NewCreateCredentialOfferRequest("natural_person_jwt", credentials["passport"].Subject).WithPreAuthorized(true).ToValues()
		req.WithVaultToken(maxVaultToken.Token)
		offer, err := req.Fetch[protocol.CredentialOfferURI](http.DefaultClient)
		if err != nil {
			return nil, err
		}
		return protocol.NewDirectPostResponse(offer.OfferLink()), nil
	}))
	return tv
}
