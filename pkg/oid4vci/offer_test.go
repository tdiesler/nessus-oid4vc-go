package oid4vci

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
)

// TestNewOfferState confirms a new offer requires a credential
// configuration id and a target user, starts without grants, and embeds
// its OfferId behind distinct secrets in its Nonce and IssuerState.
func TestNewOfferState(t *testing.T) {
	_, err := NewOfferState(testIssuer, nil, co.UserAlice, co.UserMax, time.Minute)
	require.ErrorContains(t, err, "credential configuration id")

	_, err = NewOfferState(testIssuer, []string{"natural_person_sd"}, "", co.UserMax, time.Minute)
	require.ErrorContains(t, err, "target user")

	offer, err := NewOfferState(testIssuer, []string{"natural_person_sd"}, co.UserAlice, co.UserMax, time.Minute)
	require.NoError(t, err)
	require.Equal(t, testIssuer, offer.CredentialOffer.CredentialIssuer)
	require.Equal(t, []string{"natural_person_sd"}, offer.CredentialOffer.CredentialConfigurationIds)
	require.Empty(t, offer.CredentialOffer.Grants.Types())
	require.True(t, strings.HasSuffix(offer.Nonce, ":"+offer.OfferId))
	require.True(t, strings.HasSuffix(offer.IssuerState, ":"+offer.OfferId))
	require.NotEqual(t, offer.Nonce, offer.IssuerState)
	require.False(t, offer.Expired())
}

// TestOfferStoreByIssuerState confirms an offer is found by its
// IssuerState only once it carries an authorization_code grant, and not
// by a key embedding its OfferId behind another secret.
func TestOfferStoreByIssuerState(t *testing.T) {
	store := NewOfferStore()
	offer := newTestOffer(t, time.Minute)
	store.Put(offer)

	_, err := store.ByIssuerState(offer.IssuerState)
	require.Error(t, err)

	offer.WithAuthorizationCodeGrant()
	require.Equal(t, offer.IssuerState, offer.CredentialOffer.Grants.AuthorizationCode.IssuerState)
	found, err := store.ByIssuerState(offer.IssuerState)
	require.NoError(t, err)
	require.Same(t, offer, found)

	_, err = store.ByIssuerState("forged:" + offer.OfferId)
	require.Error(t, err)
}

// TestOfferStoreByNonce confirms an offer is found by its Nonce, not by a
// key embedding its OfferId behind another secret or by an unknown or
// malformed key, and no longer once removed.
func TestOfferStoreByNonce(t *testing.T) {
	store := NewOfferStore()
	offer := newTestOffer(t, time.Minute)
	store.Put(offer)

	found, err := store.ByNonce(offer.Nonce)
	require.NoError(t, err)
	require.Same(t, offer, found)

	for _, nonce := range []string{"forged:" + offer.OfferId, "secret:unknown", "malformed", ""} {
		_, err = store.ByNonce(nonce)
		require.Error(t, err, nonce)
	}

	store.Remove(offer.OfferId)
	_, err = store.ByNonce(offer.Nonce)
	require.Error(t, err)
}

// TestOfferStoreByPreAuthorizedCode confirms an offer with a
// pre-authorized_code grant is found by its code, records the required
// tx_code, and is no longer found by it once removed.
func TestOfferStoreByPreAuthorizedCode(t *testing.T) {
	store := NewOfferStore()
	offer := newTestOffer(t, time.Minute).WithPreAuthorizedCodeGrant("pre-auth-code", "A1B2C3")
	store.Put(offer)

	grant := offer.CredentialOffer.Grants.PreAuthorizedCode
	require.Equal(t, "pre-auth-code", grant.PreAuthorizedCode)
	require.Equal(t, 6, grant.TxCode.Length)
	require.Equal(t, "A1B2C3", offer.TxCode)

	found, err := store.ByPreAuthorizedCode("pre-auth-code")
	require.NoError(t, err)
	require.Same(t, offer, found)

	_, err = store.ByPreAuthorizedCode("other-code")
	require.Error(t, err)

	store.Remove(offer.OfferId)
	_, err = store.ByPreAuthorizedCode("pre-auth-code")
	require.Error(t, err)
}

// TestOfferStoreDropsExpiredOffers confirms an expired offer is found by
// none of its lookup keys.
func TestOfferStoreDropsExpiredOffers(t *testing.T) {
	store := NewOfferStore()
	offer := newTestOffer(t, -time.Second).WithAuthorizationCodeGrant().WithPreAuthorizedCodeGrant("pre-auth-code", "")
	store.Put(offer)
	require.True(t, offer.Expired())

	_, err := store.ByNonce(offer.Nonce)
	require.Error(t, err)
	_, err = store.ByIssuerState(offer.IssuerState)
	require.Error(t, err)
	_, err = store.ByPreAuthorizedCode("pre-auth-code")
	require.Error(t, err)
}

// Private -------------------------------------------------------------------------------------------------------------

// newTestOffer constructs an offer of natural_person_sd for alice, created
// by max, expiring after ttl.
func newTestOffer(t *testing.T, ttl time.Duration) *OfferState {
	offer, err := NewOfferState(testIssuer, []string{"natural_person_sd"}, co.UserAlice, co.UserMax, ttl)
	require.NoError(t, err)
	return offer
}
