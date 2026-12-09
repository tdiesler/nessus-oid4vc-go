package cmd

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/checkin"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vci"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

// TestCheckin drives the airport check-in end to end against a check-in
// service trusting the test issuer: alice holds her passport and the
// airline ticket max booked and offered her; she presents both to the
// check-in service with vp present, which records her boarding pass and
// answers with a pre-authorized offer of it, which lands in her wallet and
// redeems into a boarding pass for her flight. A ticket naming someone
// else is refused. Depends on vault-setup's check-in onboarding.
func TestCheckin(t *testing.T) {
	iss := holder.IssuerVault

	snapshot := oid4vci.TakeWalletSnapshot(t, iss)
	defer func() { _ = snapshot.Restore() }()
	clearOffers(t, iss)

	// Alice's passport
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
	get := NewVcGetOpts()
	get.Issuer = iss
	get.User = co.UserAlice
	get.CredentialIdentifier = "natural_person_jwt_0000"
	require.NoError(t, get.Run())

	// Her airline ticket
	t.Cleanup(snapshotKv(t, "airline/"+co.UserAlice+"/airline_ticket"))
	issueTicket(t, iss, "Alice Wonderland")

	// The check-in service
	service := startTestCheckin(t)
	t.Cleanup(func() { deleteBoardingPass(t, co.UserAlice) })

	// Alice checks in, receiving the boarding pass offer
	present := NewVpPresentOpts()
	present.Issuer = iss
	present.User = co.UserAlice
	present.RequestUri = service.RequestUrl()
	require.NoError(t, present.Run())

	// The offer redeems into her boarding pass
	fetch := NewOfferGetOpts()
	fetch.Issuer = iss
	require.NoError(t, fetch.Run())
	redeem := NewVcRedeemOpts()
	redeem.Issuer = iss
	redeem.FromOffer = true
	require.NoError(t, redeem.Run())
	boardingPass := credentialClaims(t, aliceConnection(t, iss).Credentials["boarding_pass_jwt_0000"])
	require.Equal(t, "Alice Wonderland", boardingPass["passengerName"])
	require.Equal(t, "BA123", boardingPass["flightNumber"])
	require.Equal(t, "2026-12-24T08:30:00Z", boardingPass["departureDateTime"])
	require.NotEmpty(t, boardingPass["seat"])
	require.NotEmpty(t, boardingPass["gate"])

	// A ticket naming someone else is refused
	issueTicket(t, iss, "Bob Builder")
	require.ErrorContains(t, present.Run(), "the ticket isn't for the passport holder")
}

// Private ---------------------------------------------------------------------------------------------------------------

// checkinDbUrl returns the check-in database's configured URL.
func checkinDbUrl(t *testing.T) string {
	t.Helper()
	cfg, err := co.GetAppConfig()
	require.NoError(t, err)
	return cfg.Databases["checkin"]
}

// deleteBoardingPass deletes passenger's boarding pass from the check-in
// database, with desk credentials obtained as max and revoked again.
func deleteBoardingPass(t *testing.T, passenger string) {
	t.Helper()
	maxVaultToken, err := vault.UserpassLogin(co.UserMax, co.UserPassword)
	require.NoError(t, err)
	databases := vault.NewDatabaseAccessor()
	credentials, err := databases.Credentials(maxVaultToken, "checkin-desk")
	require.NoError(t, err)
	defer func() { require.NoError(t, databases.RevokeLease(maxVaultToken, credentials.LeaseId)) }()

	connConfig, err := pgx.ParseConfig(checkinDbUrl(t))
	require.NoError(t, err)
	connConfig.User = credentials.Username
	connConfig.Password = credentials.Password
	conn, err := pgx.ConnectConfig(context.Background(), connConfig)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.Background()) }()
	_, err = conn.Exec(context.Background(), `DELETE FROM boarding_passes WHERE passenger = $1`, passenger)
	require.NoError(t, err)
}

// issueTicket has max book alice's flight in the airline's KV tree, naming
// passengerName, and offer her the ticket, which she redeems as
// airline_ticket_jwt.
func issueTicket(t *testing.T, iss, passengerName string) {
	t.Helper()
	maxVaultToken, err := vault.UserpassLogin(co.UserMax, co.UserPassword)
	require.NoError(t, err)
	maxClient, err := vault.NewClient(maxVaultToken.Token)
	require.NoError(t, err)
	_, err = maxClient.KVv2("secret").Put(context.Background(), "airline/"+co.UserAlice+"/airline_ticket", map[string]any{
		"ticketRef":         "TKT-TEST01",
		"passengerName":     passengerName,
		"flightNumber":      "BA123",
		"route":             "LHR-JFK",
		"departureDateTime": "2026-12-24T08:30:00Z",
	})
	require.NoError(t, err)

	login := NewLoginOpts()
	login.Issuer = iss
	login.User = co.UserMax
	login.Password = co.UserPassword
	require.NoError(t, login.Run())
	create := NewOfferCreateOpts()
	create.Issuer = iss
	create.CredentialConfigurationId = "airline_ticket_jwt"
	create.TargetUser = co.UserAlice
	require.NoError(t, create.Run())
	fetch := NewOfferGetOpts()
	fetch.Issuer = iss
	require.NoError(t, fetch.Run())
	redeem := NewVcRedeemOpts()
	redeem.Issuer = iss
	redeem.FromOffer = true
	redeem.Password = co.UserPassword
	require.NoError(t, redeem.Run())
}

// startTestCheckin starts a check-in service issuing through the test
// issuer, acting as max, and stops it on cleanup.
func startTestCheckin(t *testing.T) *checkin.Service {
	t.Helper()
	service, err := checkin.NewService(co.NewCheckinConfig("http://127.0.0.1:9030", "", testIssuer.BaseURL,
		checkinDbUrl(t), "checkin-query.json", co.UserMax, co.UserPassword))
	require.NoError(t, err)
	require.NoError(t, service.Start())
	t.Cleanup(func() { _ = service.Shutdown() })
	return service
}
