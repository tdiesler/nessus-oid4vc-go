package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vci"
)

// TestAirportDemo walks through the airport demo end to end, in each
// credential format, against the test issuer and in-process check-in and
// gate services: alice gets her passport; max books her flight and offers
// her the airline ticket, which she redeems; she checks in with ticket and
// passport, redeeming the boarding pass offer check-in answers with; and
// she boards at the gate with boarding pass and passport. Depends on
// vault-setup's check-in onboarding.
func TestAirportDemo(t *testing.T) {
	iss := holder.IssuerVault

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()
	t.Cleanup(snapshotKv(t, "airline/"+co.UserAlice+"/airline_ticket"))
	t.Cleanup(func() { deleteBoardingPass(t, co.UserAlice) })

	checkin := startTestCheckin(t)
	gate := startTestGate(t, "127.0.0.1:9040", testGate)

	for _, vcFmt := range []string{"jwt", "sd"} {
		t.Run(vcFmt, func(t *testing.T) {
			clearOffers(t, iss)
			clearCredentials(t, iss)

			// 1 - Alice gets her passport
			issuePassport(t, iss, vcFmt)

			// 2 - Max books her flight; she redeems the airline ticket
			issueTicket(t, iss, vcFmt, "Alice Wonderland")

			// 3 - She checks in, redeeming the boarding pass in the ticket's format
			issueBoardingPass(t, iss, checkin)
			boardingPass := credentialClaims(t, aliceConnection(t, iss).Credentials["boarding_pass_"+vcFmt+"_0000"])
			require.Equal(t, "Alice Wonderland", boardingPass["passengerName"])
			require.Equal(t, "BA123", boardingPass["flightNumber"])
			require.Equal(t, "2026-12-24T08:30:00Z", boardingPass["departureDateTime"])
			require.Equal(t, testGate, boardingPass["gate"])
			require.NotEmpty(t, boardingPass["seat"])

			// 4 - She boards at the gate
			wallet, err := holder.NewWallet(iss, co.UserAlice)
			require.NoError(t, err)
			summary, err := wallet.Present(gate.RequestUrl())
			require.NoError(t, err)
			require.True(t, summary.Board)
			require.Len(t, summary.Presented, 2)
			require.Equal(t, "boarding_pass_"+vcFmt, summary.Presented[0].QueryId)
			require.Equal(t, "passport_"+vcFmt, summary.Presented[1].QueryId)
		})
	}
}

// Private ---------------------------------------------------------------------------------------------------------------

// clearCredentials removes every credential alice holds with iss from the
// wallet.
func clearCredentials(t *testing.T, iss string) {
	t.Helper()
	w, err := holder.NewWallet(iss, co.UserAlice)
	require.NoError(t, err)
	if conn := w.Issuer().Users[co.UserAlice]; conn != nil {
		conn.Credentials = nil
	}
	require.NoError(t, w.Save())
}
