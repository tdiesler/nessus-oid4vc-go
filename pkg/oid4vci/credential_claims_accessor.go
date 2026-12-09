package oid4vci

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

// databaseQueryTimeout bounds a database claims mapper's connection and
// query.
const databaseQueryTimeout = 10 * time.Second

// CredentialClaimsAccessor ============================================================================================

// CredentialClaimsAccessor reads a credential subject's claim values from
// where a credential configuration's claims mapper (see
// co.ClaimsMapperConfig) says they live.
type CredentialClaimsAccessor interface {

	// ReadClaims reads subject's claim values, authenticated as vaultToken.
	ReadClaims(vaultToken *vault.AccessToken, subject string) (map[string]any, error)
}

// DatabaseCredentialClaimsAccessor ====================================================================================

// DatabaseCredentialClaimsAccessor reads a subject's claims from a Postgres
// database Vault doesn't own: at Url, with short-lived credentials from
// Vault's database secrets engine role Role, as the one row Query returns
// for the subject's username as its $1 parameter, its columns named after
// the claims.
type DatabaseCredentialClaimsAccessor struct {
	Url   string
	Role  string
	Query string
}

// NewDatabaseCredentialClaimsAccessor constructs a
// DatabaseCredentialClaimsAccessor.
func NewDatabaseCredentialClaimsAccessor(url, role, query string) DatabaseCredentialClaimsAccessor {
	return DatabaseCredentialClaimsAccessor{Url: url, Role: role, Query: query}
}

// ReadClaims obtains database credentials with vaultToken, reads subject's
// row with them, and revokes their lease again.
func (a DatabaseCredentialClaimsAccessor) ReadClaims(vaultToken *vault.AccessToken, subject string) (map[string]any, error) {

	// Obtain short-lived credentials, revoked once read
	databases := vault.NewDatabaseAccessor()
	credentials, err := databases.Credentials(vaultToken, a.Role)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := databases.RevokeLease(vaultToken, credentials.LeaseId); err != nil {
			co.WarnF("Cannot revoke database credentials: %v", err)
		}
	}()

	// Connect with them
	connConfig, err := pgx.ParseConfig(a.Url)
	if err != nil {
		return nil, fmt.Errorf("database claims mapper: parse url: %w", err)
	}
	connConfig.User = credentials.Username
	connConfig.Password = credentials.Password
	ctx, cancel := context.WithTimeout(context.Background(), databaseQueryTimeout)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, connConfig)
	if err != nil {
		return nil, fmt.Errorf("database claims mapper: connect: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	// Read the subject's row
	rows, err := conn.Query(ctx, a.Query, subject)
	if err != nil {
		return nil, fmt.Errorf("database claims mapper: query: %w", err)
	}
	claims, err := pgx.CollectExactlyOneRow(rows, pgx.RowToMap)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("database claims mapper: no record for %q", subject)
	}
	if err != nil {
		return nil, fmt.Errorf("database claims mapper: query: %w", err)
	}
	return claims, nil
}

// EntityCredentialClaimsAccessor ======================================================================================

// EntityCredentialClaimsAccessor reads a subject's claims from their Vault
// Identity entity metadata.
type EntityCredentialClaimsAccessor struct{}

// NewEntityCredentialClaimsAccessor constructs an EntityCredentialClaimsAccessor.
func NewEntityCredentialClaimsAccessor() EntityCredentialClaimsAccessor {
	return EntityCredentialClaimsAccessor{}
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
// describes, a database mapper's database resolved among databases.
func newCredentialClaimsAccessor(config co.ClaimsMapperConfig, databases map[string]string) (CredentialClaimsAccessor, error) {
	switch config.Type {
	case co.ClaimsMapperDatabase:
		url, ok := databases[config.Database]
		if !ok {
			return nil, fmt.Errorf("undeclared database %q", config.Database)
		}
		return NewDatabaseCredentialClaimsAccessor(url, config.Role, config.Query), nil
	case co.ClaimsMapperKv:
		return NewKvCredentialClaimsAccessor(config.Path), nil
	case co.ClaimsMapperEntity:
		return NewEntityCredentialClaimsAccessor(), nil
	default:
		return nil, fmt.Errorf("unknown claims mapper type %q", config.Type)
	}
}
