# Helm Deployment

`values-services.yaml` deploys this project's services — Postgres, Keycloak,
Vault, and the vault issuer — into a local
[Rancher Desktop](https://rancherdesktop.io/) (K3s) cluster.

## Prerequisites

Create the secrets Postgres and Keycloak need before the first deployment:

```bash
kubectl --context=rancher-desktop delete secret postgres-secret --ignore-not-found
kubectl --context=rancher-desktop create secret generic postgres-secret \
  --from-literal=POSTGRES_USER=postgres \
  --from-literal=POSTGRES_PASSWORD=<password>

kubectl --context=rancher-desktop delete secret keycloak-secret --ignore-not-found
kubectl --context=rancher-desktop create secret generic keycloak-secret \
  --from-literal=ADMIN_USERNAME=admin \
  --from-literal=ADMIN_PASSWORD=<password>
```

Keycloak also mounts its CA-signed ES256 credential signing keystore from
the `signing-keystore` secret, which this script generates (into the
git-ignored `.secret/`, reused when present) and creates:

```bash
scripts/create-signing-keystore
```

`vault-secret` is created after Vault's one-time initialization, see below.

## Deploy

Build the vault issuer's image, then deploy:

```bash
make images && make upgrade
```

which runs:

```bash
helm upgrade --kube-context=rancher-desktop --install nessus-services ./helm -f ./helm/values-services.yaml
```

## Services

| Service    | In-cluster      | NodePort          |
|------------|-----------------|-------------------|
| PostgreSQL | `postgres:5432` | `localhost:30543` |
| Keycloak   | `keycloak:8080` | `localhost:30800` |
| Vault      | `vault:8200`    | `localhost:30820` |
| Issuer     | `oid4vc-issuer:9000` | `localhost:30900` |

Keycloak UI: http://localhost:30800
Vault UI/API: http://localhost:30820
Issuer metadata: http://localhost:30900/.well-known/openid-credential-issuer

The issuer's public URL — its identifier in issued credentials, and the
base of its endpoints, including the verifier's — is `issuer.publicUrl` in
`values-services.yaml`. It logs in to Vault with its own service account
through Vault's Kubernetes auth method, which `scripts/vault-setup`
configures; it only becomes ready once Vault is initialized and set up.

## Vault initialization

Vault runs as a regular server with **integrated storage** (Raft) on a
retained volume (`vault-pvc`), so its state survives pod restarts. A new
Vault must be initialized once; the resulting root token and unseal key go
into `vault-secret`, from which the pod unseals itself on every start:

```bash
INIT=$(kubectl --context=rancher-desktop exec vault-0 -- vault operator init -key-shares=1 -key-threshold=1 -format=json) \
  && echo "$INIT" | jq -e '.root_token' >/dev/null \
  && kubectl --context=rancher-desktop delete secret vault-secret --ignore-not-found \
  && kubectl --context=rancher-desktop create secret generic vault-secret \
    --from-literal=ROOT_TOKEN="$(echo "$INIT" | jq -r '.root_token')" \
    --from-literal=UNSEAL_KEY="$(echo "$INIT" | jq -r '.unseal_keys_b64[0]')" \
  && kubectl --context=rancher-desktop delete pod vault-0
```

The chain stops before touching `vault-secret` when `vault operator init`
fails, e.g. for a Vault that is already initialized. The pod is ready once
unsealed. Keeping the unseal key in a Kubernetes secret next to the server
is a dev convenience, not a production pattern.

To log in with the root token:

```bash
export VAULT_ADDR=http://localhost:30820
vault login "$(kubectl --context=rancher-desktop get secret vault-secret -o jsonpath='{.data.ROOT_TOKEN}' | base64 -d)"
```

## Setup

```bash
scripts/vault-setup && scripts/keycloak-setup
```

`scripts/vault-setup` configures everything this project needs on top of
the initialized Vault, reading the root token from `vault-secret`. It's
**fully idempotent**: it disables and re-enables everything it owns before
recreating it, so re-running it always produces the same starting state.
`scripts/keycloak-setup` does the same for the Keycloak realm.

## Teardown

```bash
helm --kube-context=rancher-desktop uninstall nessus-services
```

The Postgres and Vault PVCs are retained (`helm.sh/resource-policy: keep`).
To start over with empty storage:

```bash
kubectl --context=rancher-desktop delete pvc postgres-pvc vault-pvc
```
