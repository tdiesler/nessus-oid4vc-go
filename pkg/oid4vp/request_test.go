package oid4vp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// TestRequestStoreAnswer checks a stored request is answered once, by its
// state: a second answer, an unknown state, and an expired request are
// refused.
func TestRequestStoreAnswer(t *testing.T) {
	store := NewRequestStore()
	query := protocol.NewDcqlQuery(protocol.NewCredentialQuery("passport", protocol.FormatDcSdJwt))
	store.Put(NewRequestState(protocol.NewPresentationRequest("x509_hash:abc", "https://verifier.test/r", "n", "s", query), time.Minute))
	store.Put(NewRequestState(protocol.NewPresentationRequest("x509_hash:abc", "https://verifier.test/r", "n2", "expired", query), -time.Second))

	request, err := store.Answer("s")
	require.NoError(t, err)
	require.Equal(t, "n", request.Request.Nonce)
	_, err = store.Answer("s")
	require.ErrorContains(t, err, "already answered")
	_, err = store.Answer("unknown")
	require.ErrorContains(t, err, "unknown or expired")
	_, err = store.Answer("expired")
	require.ErrorContains(t, err, "unknown or expired")
}
