package vault

import (
	"fmt"
)

// DatabaseCredentials =================================================================================================

// DatabaseCredentials are short-lived database credentials Vault's
// database secrets engine issued, valid until their lease, LeaseId,
// expires or is revoked.
type DatabaseCredentials struct {
	Username string
	Password string
	LeaseId  string
}

// NewDatabaseCredentials constructs DatabaseCredentials.
func NewDatabaseCredentials(username, password, leaseId string) DatabaseCredentials {
	return DatabaseCredentials{Username: username, Password: password, LeaseId: leaseId}
}

// DatabaseAccessor ====================================================================================================

// DatabaseAccessor obtains database credentials from Vault's database
// secrets engine, mounted at database/.
type DatabaseAccessor struct{}

// NewDatabaseAccessor constructs a DatabaseAccessor.
func NewDatabaseAccessor() *DatabaseAccessor {
	return &DatabaseAccessor{}
}

// Credentials reads new credentials for the database role role,
// authenticated as token, which must hold read access to
// database/creds/<role>.
func (s *DatabaseAccessor) Credentials(token *AccessToken, role string) (DatabaseCredentials, error) {
	client, err := NewClient(token.Token)
	if err != nil {
		return DatabaseCredentials{}, err
	}

	secret, err := client.Logical().Read("database/creds/" + role)
	if err != nil {
		return DatabaseCredentials{}, fmt.Errorf("read database credentials for role %q: %w", role, err)
	}
	if secret == nil || secret.Data == nil {
		return DatabaseCredentials{}, fmt.Errorf("read database credentials for role %q: no data in response", role)
	}
	username, _ := secret.Data["username"].(string)
	password, _ := secret.Data["password"].(string)
	return NewDatabaseCredentials(username, password, secret.LeaseID), nil
}

// RevokeLease revokes the lease leaseId, authenticated as token, which must
// hold update access to sys/leases/revoke/<leaseId>. Revoking database
// credentials' lease drops their database user.
func (s *DatabaseAccessor) RevokeLease(token *AccessToken, leaseId string) error {
	client, err := NewClient(token.Token)
	if err != nil {
		return err
	}
	if _, err := client.Logical().Write("sys/leases/revoke/"+leaseId, nil); err != nil {
		return fmt.Errorf("revoke lease %q: %w", leaseId, err)
	}
	return nil
}
