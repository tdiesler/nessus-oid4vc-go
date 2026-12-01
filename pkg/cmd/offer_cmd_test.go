package cmd

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vci"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// TestOfferCreate logs in as the Keycloak realm's offer-creating user —
// that login making it the issuer's current login user — and creates
// credential offers bound to alice: once through the offer create command,
// and once per grant/response type combination through the wallet, which
// leaves QR codes unopened. Each JSON response must reference an offer
// held by the issuer's credential-offer endpoint and be delivered to
// alice's wallet, and each QR response must carry a PNG.
func TestOfferCreate(t *testing.T) {
	iss := holder.IssuerKeycloak
	credConfigId := "oid4vc_natural_person_jwt"

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()

	login := NewLoginOpts()
	login.Issuer = iss
	login.User = co.UserMax
	login.Password = co.UserPassword
	require.NoError(t, login.Run())

	create := NewOfferCreateOpts()
	create.Issuer = iss
	create.CredentialConfigurationId = credConfigId
	create.PreAuth = true
	create.TargetUser = co.UserAlice
	require.NoError(t, create.Run())

	w, err := holder.NewWallet(iss, "")
	require.NoError(t, err)
	require.Equal(t, co.UserMax, w.Username())
	offerPrefix := w.Issuer().IssuerURL + "/protocol/oid4vc/credential-offer/"
	pngMagic := []byte("\x89PNG\r\n\x1a\n")

	cases := []struct {
		preAuth      bool
		responseType string
	}{
		{preAuth: true, responseType: protocol.OfferResponseUri},
		{preAuth: false, responseType: protocol.OfferResponseUri},
		{preAuth: true, responseType: protocol.OfferResponseUriQr},
		{preAuth: true, responseType: protocol.OfferResponseQr},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%s/preAuth=%t", c.responseType, c.preAuth), func(t *testing.T) {

			offer, err := w.CreateOffer(credConfigId, co.UserAlice, c.preAuth, false, c.responseType)
			require.NoError(t, err)

			alice, err := holder.NewWallet(iss, co.UserAlice)
			require.NoError(t, err)
			offerURIs := alice.Issuer().Users[co.UserAlice].CredentialOfferURIs

			if c.responseType == protocol.OfferResponseQr {
				require.Empty(t, offer.OfferLink())
			} else {
				uri, err := url.Parse(offer.OfferLink())
				require.NoError(t, err)
				require.Equal(t, "openid-credential-offer", uri.Scheme)
				offerUri := uri.Query().Get("credential_offer_uri")
				require.True(t, strings.HasPrefix(offerUri, offerPrefix), offerUri)
				require.NotEmpty(t, offerURIs)
				received := offerURIs[len(offerURIs)-1]
				require.Equal(t, offer.Nonce, received.Nonce)
				require.Empty(t, received.QrCode)
			}

			if c.responseType == protocol.OfferResponseUri {
				require.Empty(t, offer.QrPng)
			} else {
				require.True(t, bytes.HasPrefix(offer.QrPng, pngMagic))
			}
		})
	}
}

// TestOfferGet logs in as the Keycloak realm's offer-creating user and
// creates two credential offers bound to alice — a pre-authorized_code
// grant offer, then an authorization_code grant offer — and fetches them
// by index, without naming the holding user: with two held, an index is
// required; fetching index 2 must replace the authorization_code offer's
// uri with its offer, leaving the other as the only one, fetchable without
// an index. Fetching again must fail, with no credential offer uri left.
func TestOfferGet(t *testing.T) {
	iss := holder.IssuerKeycloak
	credConfigId := "oid4vc_natural_person_jwt"

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()

	clearOffers(t, iss)

	login := NewLoginOpts()
	login.Issuer = iss
	login.User = co.UserMax
	login.Password = co.UserPassword
	require.NoError(t, login.Run())

	for _, preAuth := range []bool{true, false} {
		create := NewOfferCreateOpts()
		create.Issuer = iss
		create.CredentialConfigurationId = credConfigId
		create.PreAuth = preAuth
		create.TargetUser = co.UserAlice
		require.NoError(t, create.Run())
	}

	show := NewShowOffersOpts()
	show.Issuer = iss
	require.NoError(t, show.Run())

	get := NewOfferGetOpts()
	get.Issuer = iss
	require.ErrorContains(t, get.Run(), "2 credential offer uris held")

	get.Index = 2
	require.NoError(t, get.Run())
	conn := aliceConnection(t, iss)
	require.Len(t, conn.CredentialOfferURIs, 1)
	require.Len(t, conn.CredentialOffers, 1)
	authCodeOffer := conn.CredentialOffers[0]
	require.Contains(t, authCodeOffer.CredentialConfigurationIds, credConfigId)
	require.NotNil(t, authCodeOffer.Grants.AuthorizationCode)
	require.Nil(t, authCodeOffer.Grants.PreAuthorizedCode)

	get.Index = 0
	require.NoError(t, get.Run())
	conn = aliceConnection(t, iss)
	require.Empty(t, conn.CredentialOfferURIs)
	require.Len(t, conn.CredentialOffers, 2)
	preAuthOffer := conn.CredentialOffers[1]
	require.NotNil(t, preAuthOffer.Grants.PreAuthorizedCode)
	require.NotEmpty(t, preAuthOffer.Grants.PreAuthorizedCode.PreAuthorizedCode)

	require.NoError(t, show.Run())
	require.ErrorContains(t, get.Run(), "no credential offer uri held")
}

// Private -------------------------------------------------------------------------------------------------------------

// aliceConnection reloads alice's connection with iss from the wallet.
func aliceConnection(t *testing.T, iss string) *holder.Connection {
	w, err := holder.NewWallet(iss, co.UserAlice)
	require.NoError(t, err)
	conn := w.Issuer().Users[co.UserAlice]
	require.NotNil(t, conn)
	return conn
}

// clearOffers removes every credential offer uri and credential offer
// iss's users hold from the wallet.
func clearOffers(t *testing.T, iss string) {
	w, err := holder.NewWallet(iss, co.UserAlice)
	require.NoError(t, err)
	for _, conn := range w.Issuer().Users {
		conn.CredentialOfferURIs = nil
		conn.CredentialOffers = nil
	}
	require.NoError(t, w.Save())
}
