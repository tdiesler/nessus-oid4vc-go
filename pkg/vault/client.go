package vault

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/hashicorp/vault/api"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
)

// serviceAccountTokenPath is where Kubernetes mounts a pod's service
// account token.
const serviceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// serviceLogin caches the running service's own Vault token, from its
// Kubernetes auth login.
var serviceLogin struct {
	mu    sync.Mutex
	token *AccessToken
}

// NewClient returns a fresh, unauthenticated Vault client pointing to common Vault.Addr
// (or the library default, driven by VAULT_ADDR, when addr is empty).
func NewClient(token ...string) (*api.Client, error) {
	cfg, err := co.GetAppConfig()
	if err != nil {
		return nil, err
	}
	apicfg := api.DefaultConfig()
	apicfg.Address = cfg.VaultAddr
	client, err := api.NewClient(apicfg)
	if err != nil {
		return nil, err
	}
	if len(token) > 0 {
		client.SetToken(token[0])
	}
	return client, nil
}

// ServiceClient returns a Vault client authenticated as the service this
// process runs — the issuer, check-in, or gate — itself: logged in through the Kubernetes auth method as role
// cfg.VaultKubernetesRole with its pod's service account token — logging
// in again shortly before that token expires — or, without a role, with
// the root token.
func ServiceClient() (*api.Client, error) {
	cfg, err := co.GetAppConfig()
	if err != nil {
		return nil, err
	}
	if cfg.VaultKubernetesRole == "" {
		return RootClient()
	}

	serviceLogin.mu.Lock()
	defer serviceLogin.mu.Unlock()
	if serviceLogin.token == nil || time.Until(serviceLogin.token.ExpiresAt) < time.Minute {
		if serviceLogin.token, err = KubernetesLogin(cfg.VaultKubernetesRole); err != nil {
			return nil, err
		}
	}
	return NewClient(serviceLogin.token.Token)
}

// RootClient returns a Vault client authenticated with the local dev
// Vault's root token, fetched the same way scripts/vault-setup does.
func RootClient() (*api.Client, error) {
	cfg, err := co.GetAppConfig()
	if err != nil {
		return nil, err
	}
	if cfg.RootToken == "" {
		return nil, fmt.Errorf("no root token")
	}
	return NewClient(cfg.RootToken)
}

// DiscoverClientId provides general mapping from a client's name to its client_id.
func DiscoverClientId(clientName string) (string, error) {
	client, err := RootClient()
	if err != nil {
		return "", err
	}

	secret, err := client.Logical().Read("identity/oidc/client/" + clientName)
	if err != nil {
		return "", fmt.Errorf("read oidc client %q: %w", clientName, err)
	}
	if secret == nil {
		return "", fmt.Errorf("oidc client %q not found", clientName)
	}
	clientId, ok := secret.Data["client_id"].(string)
	if !ok || clientId == "" {
		return "", fmt.Errorf("oidc client %q has no client_id", clientName)
	}
	return clientId, nil
}

// DiscoverClientSecret provides general mapping from a client's name to its client_secret.
func DiscoverClientSecret(clientName string) (string, error) {
	client, err := RootClient()
	if err != nil {
		return "", err
	}

	secret, err := client.Logical().Read("identity/oidc/client/" + clientName)
	if err != nil {
		return "", fmt.Errorf("read oidc client %q: %w", clientName, err)
	}
	if secret == nil {
		return "", fmt.Errorf("oidc client %q not found", clientName)
	}
	clientSecret, ok := secret.Data["client_secret"].(string)
	if !ok || clientSecret == "" {
		return "", fmt.Errorf("oidc client %q has no client_secret", clientName)
	}
	return clientSecret, nil
}

// KubernetesLogin logs in through Vault's Kubernetes auth method as role,
// with this pod's service account token.
func KubernetesLogin(role string) (*AccessToken, error) {
	jwt, err := os.ReadFile(serviceAccountTokenPath)
	if err != nil {
		return nil, fmt.Errorf("read service account token: %w", err)
	}
	client, err := NewClient()
	if err != nil {
		return nil, err
	}
	secret, err := client.Logical().Write("auth/kubernetes/login", map[string]any{"role": role, "jwt": string(jwt)})
	if err != nil {
		return nil, fmt.Errorf("kubernetes login as %q: %w", role, err)
	}
	if secret == nil || secret.Auth == nil {
		return nil, fmt.Errorf("kubernetes login as %q: no auth in response", role)
	}
	return NewAccessTokenFromAuth(secret.Auth), nil
}
