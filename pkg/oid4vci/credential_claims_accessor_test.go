package oid4vci

import (
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
)

// TestCredentialClaimsAccessorMintPolicy confirms the minting accessors
// name the per-subject policy vault-setup writes for them:
// kv-mapper-<subject>-<type>, <type> being the kv path's last segment, and
// entity-mapper-<subject>.
func TestCredentialClaimsAccessorMintPolicy(t *testing.T) {
	kv := NewKvCredentialClaimsAccessor("subjects/{subject}/natural_person")
	require.Equal(t, "kv-mapper-alice-natural_person", kv.MintPolicy(co.UserAlice))

	entity := NewEntityCredentialClaimsAccessor()
	require.Equal(t, "entity-mapper-alice", entity.MintPolicy(co.UserAlice))
}

// TestNewCredentialClaimsAccessor confirms the factory returns the accessor
// each claims mapper type names, and rejects an unknown type.
func TestNewCredentialClaimsAccessor(t *testing.T) {
	kv, err := newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: co.ClaimsMapperKv, Path: "subjects/{subject}/natural_person"})
	require.NoError(t, err)
	require.Equal(t, NewKvCredentialClaimsAccessor("subjects/{subject}/natural_person"), kv)

	entity, err := newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: co.ClaimsMapperEntity})
	require.NoError(t, err)
	require.Equal(t, NewEntityCredentialClaimsAccessor(), entity)

	database, err := newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: co.ClaimsMapperDatabase, Url: "postgres://db/x", Role: "r", Query: "SELECT 1"})
	require.NoError(t, err)
	require.Equal(t, NewDatabaseCredentialClaimsAccessor("postgres://db/x", "r", "SELECT 1"), database)

	_, err = newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: "unknown"})
	require.ErrorContains(t, err, `unknown claims mapper type "unknown"`)
}
