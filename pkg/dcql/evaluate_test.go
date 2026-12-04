package dcql

import (
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jose-util/generator"
	"github.com/stretchr/testify/require"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/jwtvc"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/sdjwt"
)

// TestDisclose checks an SD-JWT VC presentation keeps only the disclosures
// the claim paths name — by their first component, deduplicated — and that
// a jwt_vc_json credential is presented as is.
func TestDisclose(t *testing.T) {
	person := newSdJwtPerson(t)

	presented, err := NewCredential(person.Disclose([][]any{{"firstName"}, {"familyName"}, {"firstName"}}))
	require.NoError(t, err)
	require.Equal(t, "Alice", presented.Claims["firstName"])
	require.Equal(t, "Wonderland", presented.Claims["familyName"])
	require.NotContains(t, presented.Claims, "email")
	require.Len(t, strings.Split(presented.Raw, "~"), 4, "issuer JWT, two disclosures, trailing empty segment")

	none, err := NewCredential(person.Disclose(nil))
	require.NoError(t, err)
	require.NotContains(t, none.Claims, "firstName")

	jwtPerson := newJwtVcPerson(t)
	require.Equal(t, jwtPerson.Raw, jwtPerson.Disclose([][]any{{"credentialSubject", "firstName"}}))
}

// TestEvaluate checks the verifier's view: presentations answering every
// credential query pass; a missing presentation, one for an unknown
// credential query, one of the wrong type, or one lacking a requested
// claim fail; and credential_sets accept any option of a required set.
func TestEvaluate(t *testing.T) {
	person := newSdJwtPerson(t)
	presentedPerson, err := NewCredential(person.Disclose([][]any{{"firstName"}, {"familyName"}}))
	require.NoError(t, err)
	ticket := newSdJwtTicket(t)

	query := protocol.NewDcqlQuery(personQuery())
	require.NoError(t, Evaluate(query, map[string][]*Credential{"passport": {presentedPerson}}))
	require.ErrorContains(t, Evaluate(query, map[string][]*Credential{}), `no credential presented for credential query "passport"`)
	require.ErrorContains(t, Evaluate(query, map[string][]*Credential{"other": {presentedPerson}}), `unknown credential query "other"`)
	require.ErrorContains(t, Evaluate(query, map[string][]*Credential{"passport": {ticket}}), `does not match credential query "passport"`)

	// Withheld disclosures don't satisfy the claims query
	withheld, err := NewCredential(person.Disclose([][]any{{"firstName"}}))
	require.NoError(t, err)
	require.ErrorContains(t, Evaluate(query, map[string][]*Credential{"passport": {withheld}}), `does not match credential query "passport"`)

	// Any option of a required credential set
	setQuery := protocol.NewDcqlQuery(personQuery(), ticketQuery()).
		WithCredentialSets(protocol.NewCredentialSetQuery([]string{"passport"}, []string{"ticket"}))
	require.NoError(t, Evaluate(setQuery, map[string][]*Credential{"ticket": {ticket}}))
	require.ErrorContains(t, Evaluate(setQuery, map[string][]*Credential{}), "credential set 0 is not satisfied")
}

// TestNewCredential checks an SD-JWT VC decodes to its vct and its payload
// with the committed disclosures applied — ignoring a disclosure whose
// digest the payload doesn't list — and a jwt_vc_json credential to its
// types and its "vc" object.
func TestNewCredential(t *testing.T) {
	person := newSdJwtPerson(t)
	require.Equal(t, protocol.FormatDcSdJwt, person.Format)
	require.Equal(t, "NaturalPerson", person.Vct)
	require.Equal(t, "Alice", person.Claims["firstName"])
	require.Equal(t, "alice", person.Claims["sub"])
	require.NotContains(t, person.Claims, "_sd")

	foreign := newSdJwtTicket(t)
	tampered, err := NewCredential(person.Disclose(nil) + strings.Split(foreign.Raw, "~")[1] + "~")
	require.NoError(t, err)
	require.NotContains(t, tampered.Claims, "flightNumber")

	jwtPerson := newJwtVcPerson(t)
	require.Equal(t, protocol.FormatJwtVcJson, jwtPerson.Format)
	require.Contains(t, jwtPerson.Types, "NaturalPerson")
	subject := jwtPerson.Claims["credentialSubject"].(map[string]any)
	require.Equal(t, "Alice", subject["firstName"])

	_, err = NewCredential("not-a-jwt")
	require.Error(t, err)
}

// TestResolvePath checks claims path pointer processing: keys, indexes,
// and null over arrays select elements; a missing key or index drops the
// element, and a component not applicable to a selected element, or an
// empty selection, fails.
func TestResolvePath(t *testing.T) {
	root := map[string]any{
		"name":      "Alice",
		"nicknames": []any{"Al", "Ally"},
		"addresses": []any{
			map[string]any{"city": "London"},
			map[string]any{"city": "Paris", "zip": "75001"},
		},
	}

	cases := []struct {
		path []any
		want []any
		ok   bool
	}{
		{path: []any{"name"}, want: []any{"Alice"}, ok: true},
		{path: []any{"nicknames", 1}, want: []any{"Ally"}, ok: true},
		{path: []any{"nicknames", float64(0)}, want: []any{"Al"}, ok: true},
		{path: []any{"addresses", nil, "city"}, want: []any{"London", "Paris"}, ok: true},
		{path: []any{"addresses", nil, "zip"}, want: []any{"75001"}, ok: true},
		{path: []any{"missing"}},
		{path: []any{"nicknames", 5}},
		{path: []any{"name", "first"}},
		{path: []any{"name", nil}},
		{path: []any{"name", -1}},
	}
	for _, c := range cases {
		got, ok := resolvePath(root, c.path)
		require.Equal(t, c.ok, ok, "path %v", c.path)
		require.Equal(t, c.want, got, "path %v", c.path)
	}
}

// TestSelect checks the wallet's view: each credential query gets the first
// held credential matching its format, meta, and claims; values and
// claim_sets narrow the match and pick the disclosed claims; a credential
// query without claims discloses none; and credential_sets select the
// first satisfiable option, tolerating an unsatisfiable optional set.
func TestSelect(t *testing.T) {
	person := newSdJwtPerson(t)
	jwtPerson := newJwtVcPerson(t)
	ticket := newSdJwtTicket(t)
	held := []*Credential{ticket, jwtPerson, person}

	// Format and meta pick the credential
	selections, err := Select(protocol.NewDcqlQuery(personQuery(), jwtPersonQuery()), held)
	require.NoError(t, err)
	require.Same(t, person, selections["passport"].Credential)
	require.Equal(t, [][]any{{"firstName"}, {"familyName"}}, selections["passport"].ClaimPaths)
	require.Same(t, jwtPerson, selections["passport_jwt"].Credential)

	// The wrong type, or a missing claim, doesn't match
	wrongVct := protocol.NewCredentialQuery("passport", protocol.FormatDcSdJwt).WithVctValues("AirlineTicket").
		WithClaims(protocol.NewClaimsQuery("firstName"))
	_, err = Select(protocol.NewDcqlQuery(wrongVct), held)
	require.ErrorContains(t, err, `no held credential matches credential query "passport"`)
	wrongType := protocol.NewCredentialQuery("passport_jwt", protocol.FormatJwtVcJson).WithTypeValues([]string{"VerifiableCredential", "AirlineTicket"})
	_, err = Select(protocol.NewDcqlQuery(wrongType), held)
	require.Error(t, err)
	missingClaim := protocol.NewCredentialQuery("passport", protocol.FormatDcSdJwt).WithClaims(protocol.NewClaimsQuery("birthDate"))
	_, err = Select(protocol.NewDcqlQuery(missingClaim), held)
	require.Error(t, err)

	// Values narrow the match
	byFlight := protocol.NewCredentialQuery("ticket", protocol.FormatDcSdJwt).
		WithClaims(protocol.NewClaimsQuery("flightNumber").WithValues("LH400", "BA123"))
	selections, err = Select(protocol.NewDcqlQuery(byFlight), held)
	require.NoError(t, err)
	require.Same(t, ticket, selections["ticket"].Credential)
	byFlight.Claims[0].WithValues("LH400")
	_, err = Select(protocol.NewDcqlQuery(byFlight), held)
	require.Error(t, err)

	// The first satisfiable claim set picks the disclosed claims
	claimSets := protocol.NewCredentialQuery("passport", protocol.FormatDcSdJwt).
		WithClaims(
			protocol.NewClaimsQuery("birthDate").WithId("birth"),
			protocol.NewClaimsQuery("firstName").WithId("first"),
			protocol.NewClaimsQuery("email").WithId("email"),
		).
		WithClaimSets([]string{"birth"}, []string{"first", "email"})
	selections, err = Select(protocol.NewDcqlQuery(claimSets), held)
	require.NoError(t, err)
	require.Equal(t, [][]any{{"firstName"}, {"email"}}, selections["passport"].ClaimPaths)

	// No claims requested, none disclosed
	noClaims := protocol.NewCredentialQuery("passport", protocol.FormatDcSdJwt).WithVctValues("NaturalPerson")
	selections, err = Select(protocol.NewDcqlQuery(noClaims), held)
	require.NoError(t, err)
	require.Nil(t, selections["passport"].ClaimPaths)

	// Credential sets: the first satisfiable option, optional sets tolerated
	boardingPass := protocol.NewCredentialQuery("boarding_pass", protocol.FormatDcSdJwt).WithVctValues("BoardingPass")
	setQuery := protocol.NewDcqlQuery(personQuery(), jwtPersonQuery(), ticketQuery(), boardingPass).
		WithCredentialSets(
			protocol.NewCredentialSetQuery([]string{"passport"}, []string{"passport_jwt"}),
			protocol.NewCredentialSetQuery([]string{"ticket"}),
			protocol.NewCredentialSetQuery([]string{"boarding_pass"}).WithRequired(false),
		)
	selections, err = Select(setQuery, held)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"passport", "ticket"}, keys(selections))

	required := protocol.NewDcqlQuery(personQuery(), boardingPass).
		WithCredentialSets(protocol.NewCredentialSetQuery([]string{"boarding_pass"}))
	_, err = Select(required, held)
	require.ErrorContains(t, err, "no held credentials satisfy credential set 0")
}

// TestValueEquals checks claim values match a claims query's values only
// with equal type and value, numbers compared numerically.
func TestValueEquals(t *testing.T) {
	require.True(t, valueEquals("BA123", "BA123"))
	require.False(t, valueEquals("BA123", "LH400"))
	require.True(t, valueEquals(true, true))
	require.False(t, valueEquals("true", true))
	require.True(t, valueEquals(float64(42), 42))
	require.True(t, valueEquals(float64(1.5), 1.5))
	require.False(t, valueEquals("42", 42))
	require.False(t, valueEquals(nil, "x"))
}

// Private -------------------------------------------------------------------------------------------------------------

// jwtPersonQuery requests a jwt_vc_json NaturalPerson's names.
func jwtPersonQuery() *protocol.CredentialQuery {
	return protocol.NewCredentialQuery("passport_jwt", protocol.FormatJwtVcJson).
		WithTypeValues([]string{"NaturalPerson"}).
		WithClaims(
			protocol.NewClaimsQuery("credentialSubject", "firstName"),
			protocol.NewClaimsQuery("credentialSubject", "familyName"),
		)
}

// keys returns m's keys.
func keys(m map[string]*Selection) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// newJwtVcPerson builds and decodes a jwt_vc_json NaturalPerson credential.
func newJwtVcPerson(t *testing.T) *Credential {
	t.Helper()
	b, err := jwtvc.NewBuilder("NaturalPerson", testSigningKey(t))
	require.NoError(t, err)
	vc, err := b.WithIssuer("https://issuer.test").WithSubject("alice").
		WithClaim("firstName", "Alice").
		WithClaim("familyName", "Wonderland").
		Build()
	require.NoError(t, err)
	credential, err := NewCredential(vc)
	require.NoError(t, err)
	return credential
}

// newSdJwtPerson builds and decodes a dc+sd-jwt NaturalPerson credential
// disclosing names and email.
func newSdJwtPerson(t *testing.T) *Credential {
	t.Helper()
	b, err := sdjwt.NewBuilder("NaturalPerson", testSigningKey(t))
	require.NoError(t, err)
	vc, err := b.WithIssuer("https://issuer.test").WithSubject("alice").
		WithDisclosableClaim("firstName", "Alice").
		WithDisclosableClaim("familyName", "Wonderland").
		WithDisclosableClaim("email", "alice@email.com").
		Build()
	require.NoError(t, err)
	credential, err := NewCredential(vc)
	require.NoError(t, err)
	return credential
}

// newSdJwtTicket builds and decodes a dc+sd-jwt AirlineTicket credential.
func newSdJwtTicket(t *testing.T) *Credential {
	t.Helper()
	b, err := sdjwt.NewBuilder("AirlineTicket", testSigningKey(t))
	require.NoError(t, err)
	vc, err := b.WithIssuer("https://issuer.test").WithSubject("alice").
		WithDisclosableClaim("flightNumber", "BA123").
		WithDisclosableClaim("passengerName", "Alice Wonderland").
		Build()
	require.NoError(t, err)
	credential, err := NewCredential(vc)
	require.NoError(t, err)
	return credential
}

// personQuery requests a dc+sd-jwt NaturalPerson's names.
func personQuery() *protocol.CredentialQuery {
	return protocol.NewCredentialQuery("passport", protocol.FormatDcSdJwt).
		WithVctValues("NaturalPerson").
		WithClaims(protocol.NewClaimsQuery("firstName"), protocol.NewClaimsQuery("familyName"))
}

// testSigningKey generates an ES256 issuer signing key.
func testSigningKey(t *testing.T) jose.SigningKey {
	t.Helper()
	_, priv, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)
	return jose.SigningKey{Algorithm: jose.ES256, Key: priv}
}

// ticketQuery requests a dc+sd-jwt AirlineTicket's flight number.
func ticketQuery() *protocol.CredentialQuery {
	return protocol.NewCredentialQuery("ticket", protocol.FormatDcSdJwt).
		WithVctValues("AirlineTicket").
		WithClaims(protocol.NewClaimsQuery("flightNumber"))
}
