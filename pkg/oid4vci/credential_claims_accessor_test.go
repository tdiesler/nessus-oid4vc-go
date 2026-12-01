package oid4vci

import (
	"testing"

	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
)

// TestCredentialClaimsAccessorMintPolicy confirms each accessor names the
// per-subject policy vault-setup writes for it: kv-mapper-<subject>-<type>,
// <type> being the kv path's last segment, and entity-mapper-<subject>.
func TestCredentialClaimsAccessorMintPolicy(t *testing.T) {
	kv, err := newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: co.ClaimsMapperKv, Path: "subjects/{subject}/natural_person"})
	require.NoError(t, err)
	require.Equal(t, "kv-mapper-alice-natural_person", kv.MintPolicy(co.UserAlice))

	entity, err := newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: co.ClaimsMapperEntity})
	require.NoError(t, err)
	require.Equal(t, "entity-mapper-alice", entity.MintPolicy(co.UserAlice))

	_, err = newCredentialClaimsAccessor(co.ClaimsMapperConfig{Type: "unknown"})
	require.ErrorContains(t, err, `unknown claims mapper type "unknown"`)
}
