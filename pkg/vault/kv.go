package vault

import (
	"context"
	"fmt"
)

// KeyValueAccessor ====================================================================================================

// KeyValueAccessor accesses a subject's claims in Vault's KV v2 secrets engine.
type KeyValueAccessor struct {
}

// NewKeyValueAccessor constructs a KeyValueAccessor.
func NewKeyValueAccessor() *KeyValueAccessor {
	return &KeyValueAccessor{}
}

// ReadKeyValueClaims reads the data at secret/{path} (e.g.
// subjects/alice/natural_person), authenticated as token — which must hold
// read access to that path (e.g. a subject's own kv-mapper-self policy, or
// an offer creator's read access to the records they offer).
func (s *KeyValueAccessor) ReadKeyValueClaims(token *AccessToken, path string) (map[string]any, error) {
	client, err := NewClient(token.Token)
	if err != nil {
		return nil, err
	}

	kv, err := client.KVv2("secret").Get(context.Background(), path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return kv.Data, nil
}
