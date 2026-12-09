package oid4vci

import (
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
)

// TestNewCredentialClaimsAccessor confirms the factory returns the accessor
// each claims mapper type names, and rejects an unknown type.
func TestNewCredentialClaimsAccessor(t *testing.T) {
	kv, err := newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: co.ClaimsMapperKv, Path: "subjects/{subject}/natural_person"}, nil)
	require.NoError(t, err)
	require.Equal(t, NewKvCredentialClaimsAccessor("subjects/{subject}/natural_person"), kv)

	entity, err := newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: co.ClaimsMapperEntity}, nil)
	require.NoError(t, err)
	require.Equal(t, NewEntityCredentialClaimsAccessor(), entity)

	database, err := newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: co.ClaimsMapperDatabase, Database: "db", Role: "r", Query: "SELECT 1"}, map[string]string{"db": "postgres://db/x"})
	require.NoError(t, err)
	require.Equal(t, NewDatabaseCredentialClaimsAccessor("postgres://db/x", "r", "SELECT 1"), database)

	_, err = newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: "unknown"}, nil)
	require.ErrorContains(t, err, `unknown claims mapper type "unknown"`)
}
