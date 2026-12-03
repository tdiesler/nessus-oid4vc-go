package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vci"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

// TestDecodeDisclosure checks decodeDisclosure recovers an SD-JWT
// disclosure's [salt, claim name, claim value] array.
func TestDecodeDisclosure(t *testing.T) {
	encoded := encodeJSONSegment(t, []any{"salt123", "email", "alice@email.com"})

	arr, err := decodeDisclosure(encoded)
	require.NoError(t, err)
	require.Equal(t, []any{"salt123", "email", "alice@email.com"}, arr)
}

// TestDecodeJWT checks decodeJWT recovers a compact JWT's header and
// payload without needing — or checking — its signature.
func TestDecodeJWT(t *testing.T) {
	header := encodeJSONSegment(t, map[string]any{"alg": "ES256", "typ": "dc+sd-jwt"})
	payload := encodeJSONSegment(t, map[string]any{"iss": "https://issuer.test", "vct": "NaturalPerson"})
	token := header + "." + payload + ".signature"

	gotHeader, gotPayload, err := decodeJWT(token)
	require.NoError(t, err)
	require.Equal(t, map[string]any{"alg": "ES256", "typ": "dc+sd-jwt"}, gotHeader)
	require.Equal(t, map[string]any{"iss": "https://issuer.test", "vct": "NaturalPerson"}, gotPayload)
}

// TestDecodeJWTRejectsWrongSegmentCount checks decodeJWT rejects a string
// that isn't a 3-segment compact JWT.
func TestDecodeJWTRejectsWrongSegmentCount(t *testing.T) {
	_, _, err := decodeJWT("not-a-jwt")
	require.Error(t, err)
}

// TestDigestDisclosure checks digestDisclosure computes an SD-JWT
// disclosure's digest as base64url(sha256(ASCII(encoded))).
func TestDigestDisclosure(t *testing.T) {
	encoded := encodeJSONSegment(t, []any{"salt123", "email", "alice@email.com"})

	sum := sha256.Sum256([]byte(encoded))
	require.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), digestDisclosure(encoded))
}

// TestFormatDisclosure checks formatDisclosure renders a string claim
// value bare (unquoted) and a non-string value JSON-encoded, matching
// scripts/keycloak-functions' decode_vc.
func TestFormatDisclosure(t *testing.T) {
	require.Equal(t, `["salt123", "email", alice@email.com]`, formatDisclosure([]any{"salt123", "email", "alice@email.com"}))
	require.Equal(t, `["salt123", "verified", true]`, formatDisclosure([]any{"salt123", "verified", true}))
}

// TestVcGetRefreshesNearExpiryToken drives vc get against the vault
// flavor with a near-expiry access token, confirming pkg/holder's existing
// refreshSession/refreshToken path (see Wallet.GetCredential) redeems the
// stored refresh token for a rotated one and still returns the credential
// — now working against the vault flavor the same way it already does
// against Keycloak.
func TestVcGetRefreshesNearExpiryToken(t *testing.T) {
	iss := holder.IssuerVault

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()

	login := NewLoginOpts()
	login.Issuer = iss
	login.User = co.UserAlice
	login.Password = co.UserPassword
	login.Scope = "natural_person"
	require.NoError(t, login.Run())

	create := NewKeyCreateOpts()
	create.Issuer = iss
	create.User = co.UserAlice
	require.NoError(t, create.Run())

	w, err := holder.NewWallet(iss, co.UserAlice)
	require.NoError(t, err)
	conn := w.Issuer().Users[co.UserAlice]
	require.NotNil(t, conn)
	originalRefreshToken := conn.Token.RefreshToken
	require.NotEmpty(t, originalRefreshToken)

	conn.Token.ExpiresAt = time.Now()
	require.NoError(t, w.Save())

	get := NewVcGetOpts()
	get.Issuer = iss
	get.User = co.UserAlice
	get.CredentialIdentifier = "natural_person_sd_0000"
	require.NoError(t, get.Run())

	w, err = holder.NewWallet(iss, co.UserAlice)
	require.NoError(t, err)
	conn = w.Issuer().Users[co.UserAlice]
	require.NotNil(t, conn)
	require.NotEqual(t, originalRefreshToken, conn.Token.RefreshToken, "refresh must rotate the stored refresh token")
	require.False(t, conn.Token.Expired())
}

// TestVcRedeem logs in as the Keycloak realm's offer-creating user and
// creates two credential offers bound to alice — a pre-authorized_code
// grant offer, then an authorization_code grant offer — which alice's
// wallet fetches. Alice then redeems both with vc redeem --from-offer,
// without naming herself: the pre-authorized offer (index 1) without any
// login, then the authorization_code offer (then the only one) with a
// headless login as alice. Each must store a freshly issued credential
// and a session for alice — the credential under the same credential
// identifier, Keycloak's for that configuration — make her current, and
// remove the offer. Offers the wallet already holds are cleared first.
func TestVcRedeem(t *testing.T) {
	iss := holder.IssuerKeycloak
	credentialIdentifier := "oid4vc_natural_person_jwt_0000"

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()

	clearOffers(t, iss)

	create := NewKeyCreateOpts()
	create.Issuer = iss
	create.User = co.UserAlice
	require.NoError(t, create.Run())

	login := NewLoginOpts()
	login.Issuer = iss
	login.User = co.UserMax
	login.Password = co.UserPassword
	require.NoError(t, login.Run())

	for _, preAuth := range []bool{true, false} {
		offer := NewOfferCreateOpts()
		offer.Issuer = iss
		offer.CredentialConfigurationId = "oid4vc_natural_person_jwt"
		offer.PreAuth = preAuth
		offer.TargetUser = co.UserAlice
		require.NoError(t, offer.Run())

		fetch := NewOfferGetOpts()
		fetch.Issuer = iss
		require.NoError(t, fetch.Run())
	}

	redeem := NewVcRedeemOpts()
	redeem.Issuer = iss
	redeem.FromOffer = true
	redeem.Index = 1
	require.NoError(t, redeem.Run())

	conn := aliceConnection(t, iss)
	require.Len(t, conn.CredentialOffers, 1)
	require.NotNil(t, conn.CredentialOffers[0].Grants.AuthorizationCode)
	preAuthVc := conn.Credentials[credentialIdentifier]
	require.NotEmpty(t, preAuthVc)
	require.NotNil(t, conn.Token)
	require.False(t, conn.Token.Anonymous)
	requireCurrentUser(t, iss, co.UserAlice)

	redeem.Index = 0
	redeem.Password = co.UserPassword
	require.NoError(t, redeem.Run())
	requireCurrentUser(t, iss, co.UserAlice)

	conn = aliceConnection(t, iss)
	require.Empty(t, conn.CredentialOffers)
	authCodeVc := conn.Credentials[credentialIdentifier]
	require.NotEmpty(t, authCodeVc)
	require.NotEqual(t, preAuthVc, authCodeVc)
	require.NotNil(t, conn.Token)
}

// TestVcRedeemVaultOffer drives the authorization_code offer flow
// against the vault issuer end to end: max logs in and creates an offer
// of natural_person_sd bound to alice, which alice's wallet fetches;
// alice then redeems it with vc redeem --from-offer and a headless login
// as herself. That must store a freshly issued credential for alice,
// remove the offer, and make alice current. Offers the wallet already
// holds are cleared first.
func TestVcRedeemVaultOffer(t *testing.T) {
	iss := holder.IssuerVault

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()

	clearOffers(t, iss)

	key := NewKeyCreateOpts()
	key.Issuer = iss
	key.User = co.UserAlice
	require.NoError(t, key.Run())

	login := NewLoginOpts()
	login.Issuer = iss
	login.User = co.UserMax
	login.Password = co.UserPassword
	require.NoError(t, login.Run())

	create := NewOfferCreateOpts()
	create.Issuer = iss
	create.CredentialConfigurationId = "natural_person_sd"
	create.TargetUser = co.UserAlice
	require.NoError(t, create.Run())

	fetch := NewOfferGetOpts()
	fetch.Issuer = iss
	require.NoError(t, fetch.Run())

	conn := aliceConnection(t, iss)
	require.Empty(t, conn.CredentialOfferURIs)
	require.Len(t, conn.CredentialOffers, 1)
	require.NotNil(t, conn.CredentialOffers[0].Grants.AuthorizationCode)

	redeem := NewVcRedeemOpts()
	redeem.Issuer = iss
	redeem.FromOffer = true
	redeem.Password = co.UserPassword
	require.NoError(t, redeem.Run())
	requireCurrentUser(t, iss, co.UserAlice)

	conn = aliceConnection(t, iss)
	require.Empty(t, conn.CredentialOffers)
	require.NotEmpty(t, conn.Credentials["natural_person_sd_0000"])
	require.NotNil(t, conn.Token)
}

// TestVcRedeemVaultPreAuthOffer drives the pre-authorized_code offer flow
// against the vault issuer end to end, for each claims accessor: max
// creates a pre-authorized offer bound to alice — of natural_person_sd
// (kv) with a tx_code, of oid4vci.TestEntityCredentialConfigurationId
// (entity) without — which
// alice's wallet fetches and redeems with vc redeem --from-offer, no
// login involved. That must store a freshly issued credential and an
// anonymous session for alice, make her current, and remove the offer;
// the stored session then fetches the credential again with vc get.
func TestVcRedeemVaultPreAuthOffer(t *testing.T) {
	iss := holder.IssuerVault

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()

	for _, c := range []struct {
		credConfigId string
		txCode       bool
	}{
		{credConfigId: "natural_person_sd", txCode: true},
		{credConfigId: oid4vci.TestEntityCredentialConfigurationId, txCode: false},
	} {
		t.Run(c.credConfigId, func(t *testing.T) {
			clearOffers(t, iss)

			key := NewKeyCreateOpts()
			key.Issuer = iss
			key.User = co.UserAlice
			require.NoError(t, key.Run())

			login := NewLoginOpts()
			login.Issuer = iss
			login.User = co.UserMax
			login.Password = co.UserPassword
			require.NoError(t, login.Run())

			w, err := holder.NewWallet(iss, co.UserMax)
			require.NoError(t, err)
			offer, err := w.CreateOffer(c.credConfigId, co.UserAlice, true, c.txCode, protocol.OfferResponseUri)
			require.NoError(t, err)
			require.Equal(t, c.txCode, offer.TxCode != "")

			fetch := NewOfferGetOpts()
			fetch.Issuer = iss
			require.NoError(t, fetch.Run())

			redeem := NewVcRedeemOpts()
			redeem.Issuer = iss
			redeem.FromOffer = true
			redeem.TxCode = offer.TxCode
			require.NoError(t, redeem.Run())
			requireCurrentUser(t, iss, co.UserAlice)

			credentialIdentifier := c.credConfigId + "_0000"
			conn := aliceConnection(t, iss)
			require.Empty(t, conn.CredentialOffers)
			require.NotEmpty(t, conn.Credentials[credentialIdentifier])
			require.NotNil(t, conn.Token)
			require.True(t, conn.Token.Anonymous)

			get := NewVcGetOpts()
			get.Issuer = iss
			get.CredentialIdentifier = credentialIdentifier
			require.NoError(t, get.Run())
		})
	}
}

// TestVcRedeemVaultTicketOffer drives the booking flow against the vault
// issuer end to end: max, as the ticket service's employee, writes alice's
// ticket into the airline's KV tree with his own Vault token, and creates
// an authorization_code offer of each ticket configuration for her, which
// alice's wallet fetches and redeems with vc redeem --from-offer and a
// headless login as herself. The ticket configurations publish no scope,
// so the wallet requests them by authorization_details; the stored
// credential must carry the ticket's claims. Any ticket alice already
// holds in Vault is restored afterward.
func TestVcRedeemVaultTicketOffer(t *testing.T) {
	iss := holder.IssuerVault

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()

	wantClaims := map[string]any{
		"ticketRef":         "TKT-TEST01",
		"passengerName":     "Alice Wonderland",
		"flightNumber":      "BA123",
		"route":             "LHR-JFK",
		"departureDateTime": "2026-12-24T08:30:00Z",
	}

	// Write alice's ticket as max
	ticketPath := "airline/" + co.UserAlice + "/airline_ticket"
	t.Cleanup(snapshotKv(t, ticketPath))
	maxVaultToken, err := vault.UserpassLogin(co.UserMax, co.UserPassword)
	require.NoError(t, err)
	maxClient, err := vault.NewClient(maxVaultToken.Token)
	require.NoError(t, err)
	_, err = maxClient.KVv2("secret").Put(context.Background(), ticketPath, wantClaims)
	require.NoError(t, err)

	for _, credConfigId := range []string{"airline_ticket_sd", "airline_ticket_jwt"} {
		t.Run(credConfigId, func(t *testing.T) {
			clearOffers(t, iss)

			key := NewKeyCreateOpts()
			key.Issuer = iss
			key.User = co.UserAlice
			require.NoError(t, key.Run())

			// Create the offer as max
			login := NewLoginOpts()
			login.Issuer = iss
			login.User = co.UserMax
			login.Password = co.UserPassword
			require.NoError(t, login.Run())

			create := NewOfferCreateOpts()
			create.Issuer = iss
			create.CredentialConfigurationId = credConfigId
			create.TargetUser = co.UserAlice
			require.NoError(t, create.Run())

			// Fetch and redeem it as alice
			fetch := NewOfferGetOpts()
			fetch.Issuer = iss
			require.NoError(t, fetch.Run())

			redeem := NewVcRedeemOpts()
			redeem.Issuer = iss
			redeem.FromOffer = true
			redeem.Password = co.UserPassword
			require.NoError(t, redeem.Run())

			// Check the stored credential's claims
			conn := aliceConnection(t, iss)
			require.Empty(t, conn.CredentialOffers)
			vc := conn.Credentials[credConfigId+"_0000"]
			require.NotEmpty(t, vc)
			require.Equal(t, wantClaims, credentialClaims(t, vc))
		})
	}
}

// Private ---------------------------------------------------------------------------------------------------------------

// credentialClaims returns vc's subject claims, without verifying its
// signature: an SD-JWT VC's disclosed claims, or a jwt_vc_json
// credential's credentialSubject.
func credentialClaims(t *testing.T, vc string) map[string]any {
	t.Helper()

	// Decode the signed JWT's payload
	parts := strings.Split(vc, "~")
	_, payload, err := decodeJWT(parts[0])
	require.NoError(t, err)

	// jwt_vc_json: the claims are the credentialSubject
	if len(parts) == 1 {
		return payload["vc"].(map[string]any)["credentialSubject"].(map[string]any)
	}

	// dc+sd-jwt: the claims are the disclosures
	subject := map[string]any{}
	for _, disclosure := range parts[1:] {
		if disclosure == "" {
			continue
		}
		decoded, err := decodeDisclosure(disclosure)
		require.NoError(t, err)
		subject[decoded[1].(string)] = decoded[2]
	}
	return subject
}

// encodeJSONSegment JSON-marshals v and base64url-encodes it, the way a
// JWT/disclosure segment is encoded.
func encodeJSONSegment(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(data)
}

// requireCurrentUser requires iss's current user to be username.
func requireCurrentUser(t *testing.T, iss, username string) {
	_, current, err := holder.CurrentState(iss)
	require.NoError(t, err)
	require.Equal(t, username, current)
}

// snapshotKv captures the KV v2 record at path under secret/, read with the
// root token, and returns a function putting it back — or deleting the
// record, when there was none.
func snapshotKv(t *testing.T, path string) func() {
	t.Helper()

	root, err := vault.RootClient()
	require.NoError(t, err)
	kv := root.KVv2("secret")
	secret, err := kv.Get(context.Background(), path)
	if err != nil {
		require.ErrorIs(t, err, api.ErrSecretNotFound)
		return func() { _ = kv.DeleteMetadata(context.Background(), path) }
	}
	return func() { _, _ = kv.Put(context.Background(), path, secret.Data) }
}
