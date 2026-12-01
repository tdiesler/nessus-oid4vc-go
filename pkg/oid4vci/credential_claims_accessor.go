package oid4vci

import (
	"fmt"
	"path"
	"strings"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

// CredentialClaimsAccessor ============================================================================================

// CredentialClaimsAccessor reads a credential subject's claim values from
// where a credential configuration's claims mapper (see
// co.ClaimsMapperConfig) says they live, and names the Vault policy
// granting a token read access to them — the one a token minted for a
// pre-authorized code must carry.
type CredentialClaimsAccessor interface {

	// MintPolicy returns the name of the per-subject Vault policy granting
	// read access to subject's claims through this accessor.
	MintPolicy(subject string) string

	// ReadClaims reads subject's claim values, authenticated as vaultToken.
	ReadClaims(vaultToken *vault.AccessToken, subject string) (map[string]any, error)
}

// EntityCredentialClaimsAccessor ======================================================================================

// EntityCredentialClaimsAccessor reads a subject's claims from their Vault
// Identity entity metadata.
type EntityCredentialClaimsAccessor struct{}

// NewEntityCredentialClaimsAccessor constructs an EntityCredentialClaimsAccessor.
func NewEntityCredentialClaimsAccessor() EntityCredentialClaimsAccessor {
	return EntityCredentialClaimsAccessor{}
}

// MintPolicy returns entity-mapper-<subject>, granting read access to
// identity/entity/name/<subject>.
func (a EntityCredentialClaimsAccessor) MintPolicy(subject string) string {
	return "entity-mapper-" + subject
}

// ReadClaims reads subject's Identity entity metadata.
func (a EntityCredentialClaimsAccessor) ReadClaims(vaultToken *vault.AccessToken, subject string) (map[string]any, error) {
	entity, err := vault.NewEntityAccessor().Entity(vaultToken, subject)
	if err != nil {
		return nil, err
	}

	claims := make(map[string]any, len(entity.Metadata))
	for name, value := range entity.Metadata {
		claims[name] = value
	}
	return claims, nil
}

// KvCredentialClaimsAccessor ==========================================================================================

// KvCredentialClaimsAccessor reads a subject's claims from the KV record
// at secret/<Path>, with Path's co.ClaimsMapperSubject placeholder replaced
// by the subject's username — e.g. subjects/{subject}/natural_person, one
// record per subject and credential type.
type KvCredentialClaimsAccessor struct {
	Path string
}

// NewKvCredentialClaimsAccessor constructs a KvCredentialClaimsAccessor
// reading the KV record at path, which must contain co.ClaimsMapperSubject.
func NewKvCredentialClaimsAccessor(path string) KvCredentialClaimsAccessor {
	return KvCredentialClaimsAccessor{Path: path}
}

// MintPolicy returns kv-mapper-<subject>-<type>, granting read access to
// subject's record — <type> being Path's last segment, the credential type
// the record holds claims for.
func (a KvCredentialClaimsAccessor) MintPolicy(subject string) string {
	return "kv-mapper-" + subject + "-" + path.Base(a.Path)
}

// ReadClaims reads subject's KV record.
func (a KvCredentialClaimsAccessor) ReadClaims(vaultToken *vault.AccessToken, subject string) (map[string]any, error) {
	return vault.NewKeyValueAccessor().ReadKeyValueClaims(vaultToken, a.subjectPath(subject))
}

// Private -------------------------------------------------------------------------------------------------------------

// subjectPath returns Path with its placeholder replaced by subject.
func (a KvCredentialClaimsAccessor) subjectPath(subject string) string {
	return strings.ReplaceAll(a.Path, co.ClaimsMapperSubject, subject)
}

// Functions -----------------------------------------------------------------------------------------------------------

// newCredentialClaimsAccessor returns the CredentialClaimsAccessor config
// describes.
func newCredentialClaimsAccessor(config co.ClaimsMapperConfig) (CredentialClaimsAccessor, error) {
	switch config.Type {
	case co.ClaimsMapperKv:
		return NewKvCredentialClaimsAccessor(config.Path), nil
	case co.ClaimsMapperEntity:
		return NewEntityCredentialClaimsAccessor(), nil
	default:
		return nil, fmt.Errorf("unknown claims mapper type %q", config.Type)
	}
}
