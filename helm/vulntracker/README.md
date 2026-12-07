# VulnTracker Helm deployment

This chart deploys a single FastAPI replica with persistent SQLite storage. It is intentionally **single replica**: SQLite on a ReadWriteOnce volume is not a multi-replica production database. For horizontal scaling or high availability, migrate the application to a managed PostgreSQL service and use a PostgreSQL SQLAlchemy URL.

## Prerequisites

- AKS with the OIDC issuer and Microsoft Entra Workload ID enabled
- External Secrets Operator installed in the cluster
- An Azure Key Vault and a user-assigned managed identity
- A federated identity credential for the Kubernetes service account
- The managed identity granted **Key Vault Secrets User** on the vault (least scope)
- An ingress controller and TLS certificate/secret when ingress is enabled
- A storage class that supports ReadWriteOnce PVCs

## Key Vault identity wiring

1. Enable AKS OIDC issuer and Workload Identity.
2. Create a user-assigned managed identity. Assign only the **Key Vault Secrets User** role on the target vault.
3. Create a federated credential on that identity. Use the AKS OIDC issuer URL, audience `api://AzureADTokenExchange`, and subject:
   `system:serviceaccount:<namespace>:<release-name>-vulntracker`
   (or the explicit service-account name configured in `values.yaml`).
4. Store a high-entropy signing secret in Key Vault using the key name configured by `externalSecrets.remoteSecretKey` (default: `vulntracker-secret-key`). Generate it with `python -c 'import secrets; print(secrets.token_urlsafe(48))'`.
5. Install External Secrets Operator using the official chart and configure it for the cluster.
6. Set `azureWorkloadIdentity.clientId`, `azureWorkloadIdentity.tenantId`, and `externalSecrets.vaultUrl`. Do not put the secret value in Helm values, Git, or a ConfigMap.

The chart creates a namespaced SecretStore and ExternalSecret. The operator synchronizes only `SECRET_KEY` from Key Vault into the Kubernetes Secret. AKS workload identity is used by the operator's provider flow; the application pod itself does not need Azure credentials.

## Configure and install

Copy the chart values to a private deployment file and replace all placeholders:

- `image.repository` and `image.tag` with the pushed immutable container reference (default uses the Docker Hub registry; replace the username with your actual registry namespace)
- Azure identity client ID and tenant ID
- Key Vault URL and key name
- `shareBaseUrl` with the public HTTPS origin
- `ingress.host` and TLS secret when enabling ingress
- `networkPolicy.ingressNamespace` with the ingress controller namespace

Then:

```bash
helm lint ./helm/vulntracker
helm template vulntracker ./helm/vulntracker --namespace vulntracker -f values-production.yaml
helm upgrade --install vulntracker ./helm/vulntracker \
  --namespace vulntracker --create-namespace -f values-production.yaml
```

Do not use `--set` or shell arguments to pass secret values. The signing key remains in Key Vault.

## Security properties

- Runs as UID/GID 10001, non-root, with RuntimeDefault seccomp
- Read-only root filesystem, no privilege escalation, all Linux capabilities dropped
- CPU and memory requests/limits, startup/readiness/liveness probes
- SQLite data persisted on a PVC; Recreate strategy avoids concurrent SQLite writers
- Ingress disabled by default; when enabled, TLS is required and HTTP is redirected
- NetworkPolicy permits ingress only from the configured ingress-controller namespace and egress only to cluster DNS
- Signing secret is fetched from Key Vault through External Secrets Operator
- No plaintext secrets are placed in manifests or environment values

The application contract currently accepts a share password in the URL query string. Terminate TLS at ingress and configure ingress/controller access logs to omit query strings for `/share/*`. Uvicorn access logging is disabled in the container command.

## Operational constraints

NetworkPolicy enforcement depends on the AKS CNI/network-policy implementation. Validate it in the target cluster. The egress policy intentionally blocks notifications and arbitrary outbound calls; extend it narrowly with a namespace/pod selector and port if a notification service is later deployed. Use a managed PostgreSQL database before increasing the replica count.
