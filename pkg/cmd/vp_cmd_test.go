package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vci"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// TestVpPresent drives an OpenID4VP presentation through the CLI against
// the verifier served alongside the vault issuer: alice obtains her
// natural_person credentials in both formats; max, permitted to create
// check-in requests, creates one for a DCQL query asking for both; alice
// answers it with vp present; max's result is verified, carrying the
// requested claims and alice as their subject. The request can't be
// answered twice, alice may neither create a check-in request nor read
// max's result.
func TestVpPresent(t *testing.T) {
	iss := holder.IssuerVault

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()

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

	// Max creates a check-in request for the desk's DCQL query
	login = NewLoginOpts()
	login.Issuer = iss
	login.User = co.UserMax
	login.Password = co.UserPassword
	require.NoError(t, login.Run())
	queryFile := filepath.Join(t.TempDir(), "checkin-query.json")
	require.NoError(t, os.WriteFile(queryFile, []byte(`{
	  "credentials": [
	    {"id": "passport", "format": "dc+sd-jwt", "meta": {"vct_values": ["NaturalPerson"]},
	     "claims": [{"path": ["firstName"]}, {"path": ["familyName"]}]},
	    {"id": "passport_jwt", "format": "jwt_vc_json", "meta": {"type_values": [["NaturalPerson"]]},
	     "claims": [{"path": ["credentialSubject", "email"]}]}
	  ]
	}`), 0o600))
	request := NewVerifierRequestOpts()
	request.Issuer = iss
	request.Label = "checkin"
	request.DcqlQueryFile = queryFile
	require.NoError(t, request.Run())

	query, err := protocol.ParseDcqlQuery(mustRead(t, queryFile))
	require.NoError(t, err)
	maxWallet, err := holder.NewWallet(iss, co.UserMax)
	require.NoError(t, err)
	created, err := maxWallet.CreatePresentationRequest("checkin", query)
	require.NoError(t, err)

	// Alice presents
	present := NewVpPresentOpts()
	present.Issuer = iss
	present.User = co.UserAlice
	present.RequestUri = created.RequestUri
	require.NoError(t, present.Run())

	// Max's result is verified
	result, err := maxWallet.PresentationResult(created.RequestId)
	require.NoError(t, err)
	require.Equal(t, protocol.VerificationStatusVerified, result.Status, result.Error)
	require.Equal(t, co.UserAlice, result.Credentials["passport"].Subject)
	require.Equal(t, "Alice", result.Credentials["passport"].Claims["firstName"])
	require.Equal(t, "Wonderland", result.Credentials["passport"].Claims["familyName"])
	require.NotContains(t, result.Credentials["passport"].Claims, "email", "only the requested claims are disclosed")
	subject := result.Credentials["passport_jwt"].Claims["credentialSubject"].(map[string]any)
	require.Equal(t, "alice@email.com", subject["email"])

	// The request can't be answered twice
	require.ErrorContains(t, present.Run(), "already answered")

	// Alice may neither create a check-in request nor read max's result
	aliceWallet, err := holder.NewWallet(iss, co.UserAlice)
	require.NoError(t, err)
	_, err = aliceWallet.CreatePresentationRequest("checkin", query)
	require.ErrorContains(t, err, protocol.ErrorInsufficientScope)
	_, err = aliceWallet.PresentationResult(created.RequestId)
	require.ErrorContains(t, err, "unknown or expired presentation request")
}

// Private ---------------------------------------------------------------------------------------------------------------

// mustRead returns path's content.
func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}
