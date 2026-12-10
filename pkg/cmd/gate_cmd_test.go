package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/gate"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vci"
)

// TestGate confirms a gate other than the one her boarding pass names
// denies alice boarding: she holds her passport and the boarding pass she
// got at check-in. Boarding at her own gate is part of TestAirportDemo.
// Depends on vault-setup's check-in onboarding.
func TestGate(t *testing.T) {
	iss := holder.IssuerVault

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()
	clearOffers(t, iss)

	// Alice's passport, airline ticket, and boarding pass
	issuePassport(t, iss, "jwt")
	t.Cleanup(snapshotKv(t, "airline/"+co.UserAlice+"/airline_ticket"))
	issueTicket(t, iss, "jwt", "Alice Wonderland")
	t.Cleanup(func() { deleteBoardingPass(t, co.UserAlice) })
	issueBoardingPass(t, iss, startTestCheckin(t))

	// Another gate denies her
	present := NewVpPresentOpts()
	present.Issuer = iss
	present.User = co.UserAlice
	present.RequestUri = startTestGate(t, "127.0.0.1:9041", "C3").RequestUrl()
	require.ErrorContains(t, present.Run(), "the boarding pass is for gate "+testGate+", not gate C3")
}

// Private ---------------------------------------------------------------------------------------------------------------

// testGate is the gate the test check-in service assigns boarding passes.
const testGate = "B7"

// startTestGate starts the gate service name at addr, trusting the test
// issuer, and stops it on cleanup.
func startTestGate(t *testing.T, addr, name string) *gate.Service {
	t.Helper()
	service, err := gate.NewService(co.NewGateConfig("http://"+addr, "", testIssuer.BaseURL, "gate-query.json", name))
	require.NoError(t, err)
	require.NoError(t, service.Start())
	t.Cleanup(func() { _ = service.Shutdown() })
	return service
}
