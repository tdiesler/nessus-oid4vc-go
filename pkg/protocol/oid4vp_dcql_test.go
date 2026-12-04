package protocol

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDcqlQueryValidate checks DCQL's structural rules: a valid query
// passes, and empty credentials, invalid or duplicate ids, a missing
// format or meta, an invalid claim path, claim_sets without claim ids or
// referring to unknown claims, and credential_sets referring to unknown
// credential queries fail.
func TestDcqlQueryValidate(t *testing.T) {
	valid := func() *CredentialQuery {
		return NewCredentialQuery("passport", FormatDcSdJwt).
			WithVctValues("NaturalPerson").
			WithClaims(NewClaimsQuery("firstName").WithId("first"), NewClaimsQuery("addresses", nil, "city").WithId("city")).
			WithClaimSets([]string{"first"}, []string{"first", "city"})
	}
	require.NoError(t, NewDcqlQuery(valid()).WithCredentialSets(NewCredentialSetQuery([]string{"passport"})).Validate())

	cases := []struct {
		name      string
		query     *DcqlQuery
		wantError string
	}{
		{name: "empty credentials", query: NewDcqlQuery(), wantError: "credentials must not be empty"},
		{name: "invalid id", query: NewDcqlQuery(NewCredentialQuery("pass port", FormatDcSdJwt)), wantError: `invalid credential query id "pass port"`},
		{name: "duplicate id", query: NewDcqlQuery(valid(), valid()), wantError: `duplicate credential query id "passport"`},
		{name: "missing format", query: NewDcqlQuery(NewCredentialQuery("passport", "")), wantError: "format is required"},
		{name: "missing meta", query: NewDcqlQuery(&CredentialQuery{Id: "passport", Format: FormatDcSdJwt}), wantError: "meta is required"},
		{name: "empty path", query: NewDcqlQuery(NewCredentialQuery("passport", FormatDcSdJwt).WithClaims(NewClaimsQuery())), wantError: "claim path must not be empty"},
		{name: "negative index", query: NewDcqlQuery(NewCredentialQuery("passport", FormatDcSdJwt).WithClaims(NewClaimsQuery("a", -1))), wantError: "invalid claim path component -1"},
		{name: "claim sets without ids", query: NewDcqlQuery(NewCredentialQuery("passport", FormatDcSdJwt).WithClaims(NewClaimsQuery("a")).WithClaimSets([]string{"a"})), wantError: "claims require an id with claim_sets"},
		{name: "unknown claim id", query: NewDcqlQuery(valid().WithClaimSets([]string{"other"})), wantError: `unknown claim id "other"`},
		{name: "unknown credential query id", query: NewDcqlQuery(valid()).WithCredentialSets(NewCredentialSetQuery([]string{"ticket"})), wantError: `unknown credential query id "ticket"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.ErrorContains(t, c.query.Validate(), c.wantError)
		})
	}
}

// TestParseDcqlQuery decodes a JSON query shaped like OpenID4VP 1.0's
// examples — integer and null path components, a credential set marked
// optional — and checks it round-trips; an invalid query is rejected.
func TestParseDcqlQuery(t *testing.T) {
	data := `{
	  "credentials": [
	    {"id": "passport", "format": "dc+sd-jwt", "meta": {"vct_values": ["NaturalPerson"]},
	     "claims": [{"path": ["firstName"]}, {"path": ["nationalities", 0]}, {"path": ["addresses", null, "city"]}]},
	    {"id": "passport_jwt", "format": "jwt_vc_json", "meta": {"type_values": [["NaturalPerson"]]},
	     "claims": [{"path": ["credentialSubject", "firstName"], "values": ["Alice"]}]}
	  ],
	  "credential_sets": [{"options": [["passport"], ["passport_jwt"]], "required": false}]
	}`

	q, err := ParseDcqlQuery([]byte(data))
	require.NoError(t, err)
	require.Len(t, q.Credentials, 2)
	require.Equal(t, []string{"NaturalPerson"}, q.Credentials[0].Meta.VctValues)
	require.Equal(t, [][]string{{"NaturalPerson"}}, q.Credentials[1].Meta.TypeValues)
	require.Equal(t, []any{"addresses", nil, "city"}, q.Credentials[0].Claims[2].Path)
	require.False(t, q.CredentialSets[0].IsRequired())

	roundTrip, err := json.Marshal(q)
	require.NoError(t, err)
	require.JSONEq(t, data, string(roundTrip))

	_, err = ParseDcqlQuery([]byte(`{"credentials": []}`))
	require.ErrorContains(t, err, "credentials must not be empty")
	_, err = ParseDcqlQuery([]byte(`{`))
	require.ErrorContains(t, err, "decode query")
}

// TestPathIndex checks claims path array indexes: non-negative integers,
// as int or as integral float64, and nothing else.
func TestPathIndex(t *testing.T) {
	for _, c := range []struct {
		component any
		want      int
		ok        bool
	}{
		{component: 0, want: 0, ok: true},
		{component: 3, want: 3, ok: true},
		{component: float64(2), want: 2, ok: true},
		{component: -1},
		{component: float64(1.5)},
		{component: "1"},
		{component: nil},
	} {
		got, ok := PathIndex(c.component)
		require.Equal(t, c.ok, ok, "component %v", c.component)
		require.Equal(t, c.want, got, "component %v", c.component)
	}
}
