# Agent Trust POC

This adds a containerized web application alongside the original `demo.py` lab. It uses real CSR signatures, X.509 issuance, signed registration/authentication requests, opaque access tokens, live policy checks and HTTPS between services.

## Start on Windows

Docker Desktop must be running with Linux containers enabled. No host Node installation is required.

```powershell
docker compose up --build -d
docker compose cp authority:/trust/ca.pem ./poc-transport-ca.crt
Import-Certificate -FilePath ./poc-transport-ca.crt -CertStoreLocation Cert:\CurrentUser\Root
```

Trust only the generated transport CA for this local installation. Then open **https://localhost:8443**. Use separate browser profiles for simultaneous operator and admin sessions. The application does not silently install certificates. On macOS/Linux import the exported CA into the browser/system trust store explicitly.

Accounts: `admin`, `partner-a`, `partner-b`. All use the local-only password `DemoPass!2026`. These credentials and Compose service/database secrets are demo fixtures. Only the gateway port is published, bound to loopback. Do not expose this installation publicly.

## Walkthrough

1. Sign in as `partner-a`. Name an agent and submit enrollment. Its private key is encrypted in the agent service's database; the authority receives only its CSR.
2. Sign in as `admin` in another browser profile. Select the pending agent, choose approved scopes and approve issuance. Approval activates the agent.
3. Return to the operator. Register with selected scopes, then request a token. The latest exchange shows the scope intersection. Read documents or create a recommendation.
4. Select the certificate-only path and request a token without registering. A new agent can use this path with no client registration record.
5. Change live policy as admin. Existing tokens immediately lose withdrawn resource privileges. Suspend the agent: existing tokens fail and new issuance is blocked. Reactivate to restore eligibility.
6. Request rotation as operator; approve rotation as admin. Register with the replacement certificate (registered path), or request a token (certificate-only path). Successful replacement revokes older certificates. Failed replacement retains the old key for retry.
7. Revoke a certificate as admin. Existing tokens tied to it immediately fail. Revocation cannot be undone.
8. Sign in as `partner-b`. Partner A's records must be absent; requests targeting their IDs must fail.

## Architecture and persistence

### Optional Cloudflare hostname

`infra/cloudflare-ssl-udap.patch` is prepared against the sibling `cloudflare-ssl` repository. It adds an authstack tunnel route for `demo.udap.darkedges.com` to this host's loopback gateway, a proxied DNS record, and a separate exact-host advanced edge certificate pack. The connector must run on the same host as the gateway. The patch follows the repository's existing private-CA local-origin pattern (`no_tls_verify` for this tunnel origin only); application service traffic still verifies TLS.

Apply from that repository with `git apply E:/development/projects/authr/dupa/infra/cloudflare-ssl-udap.patch`, review `terraform plan`, and apply using its established workflow. This session could prepare and validate the patch but could not write to that repository because it is outside its writable workspace. No live Cloudflare changes were applied.

Set `PUBLIC_URL=https://demo.udap.darkedges.com` in this POC's `.env` and run `docker compose up -d` before using the external hostname. This changes CSRF origin checks and JWT audiences. Use the external hostname for browser login while configured; the default remains `https://localhost:8443`. Wait for the new edge certificate's DCV/activation before browser testing.

The React/TypeScript UI is built in a Node build container and served by Nginx. Three FastAPI services separate agent key custody, authority decisions, and protected resources. PostgreSQL roles own independent schemas. Each schema has a version-one JSON state table; transactions lock its single row to serialize replay checks and mutations. This deliberately favors inspectability over throughput. It is not a scalable storage design or a migration framework.

Volumes persist database records, the issuing CA, transport certificates, and the agent encryption key. Restarting services preserves all of these. Transport and issuing CAs are separate. Certificate validity, direct issuer trust, scope ceilings, JWT audiences, short lifetimes and replay checks are enforced. Resource requests introspect with the authority over verified HTTPS and fail closed if it is unavailable.

Browser sessions use secure HttpOnly cookies and CSRF checks. Login attempts are throttled. Tokens are hashed in authority storage and encrypted in agent storage. Bearer reveal is an explicit owning-operator operation. Audit entries exclude raw bearer tokens and assertions. Protocol endpoints are `/oauth/register` and `/oauth/token`; management uses `/api`, and operator signing actions use `/agent`. Internal services are not published to the host.

## Checks and troubleshooting

For `Missing Authority Key Identifier` in health-check output, rebuild the corrected bootstrap and restart without deleting volumes:

```powershell
docker compose down
docker compose build
docker compose run --rm --no-deps bootstrap
docker compose up -d
docker compose cp authority:/trust/ca.pem ./poc-transport-ca.crt
Import-Certificate -FilePath ./poc-transport-ca.crt -CertStoreLocation Cert:\CurrentUser\Root
```

The bootstrap detects legacy transport certificates and replaces them with certificates supporting strict Python TLS verification (CA key usage and key identifiers; server key usage, authority key identifier and server-auth extended key usage). The replacement transport CA must be trusted again. Database records, agent private keys, and the separate agent-issuing CA are preserved. Subsequent runs retain compliant transport certificates. Remove the old transport CA trust entry once the replacement is working; do not use `down --volumes` for this repair.

```powershell
docker compose ps
docker compose logs --tail 100 authority agent resource gateway
docker compose exec authority python -m unittest -v
docker compose exec agent python -m poc.smoke
```

The original tests are available on the host using the original README setup. Service documentation is available inside each container at `/docs`; the gateway intentionally does not publish internal endpoints. If HTTPS fails, check that the CA was exported from the current installation and trusted in the browser being used. If Docker reports engine permission errors, verify Docker Desktop is running and the current account has engine access.

If Docker reports `all predefined address pools have been fully subnetted`, the Compose network uses an explicit subnet to bypass automatic pool allocation: `10.253.240.0/24`. This address must not overlap your existing Docker networks, LAN, or VPN. If it conflicts, set an unused subnet before starting, for example `$env:DUPA_SUBNET = '10.253.241.0/24'` in PowerShell, or persist `DUPA_SUBNET=...` in a local `.env` file. Keep the same value for subsequent Compose commands. No network or volume pruning is required for this configuration change.

Stop without removing data: `docker compose down`.

**Destructive reset:** `docker compose down --volumes` deletes all agents, keys, tokens and audit history. Restarting generates a new transport CA; remove the old trust entry and explicitly trust the new CA.

Backup requires stopping writes and backing up all named volumes together. Database-only backups cannot recover encrypted agent keys without the `agent_keys` volume. Audit search and sanitized JSON export are available in the UI and respect organisation visibility.

On Windows, `./poc/backup.ps1` stops application writers, exports PostgreSQL and the key volumes, then restarts the services. Backup archives contain private keys and must be protected. Restore automation is intentionally not included; validate recovery in a separate installation before relying on backups.

Browser acceptance source is in `web/tests`. With the stack running, install web dependencies and Playwright Chromium, then run `npx playwright test` from `web`. Browser tests ignore certificate trust errors for the generated local CA only; application service traffic always verifies TLS. The suite uses separate browser contexts for operator and administrator.

## Current limitations

This is a local trust-community POC, not a UDAP conformance claim. Synthetic resources only. No external SSO, PingFederate, OCSP/CRL, arbitrary chain building, customer delegation, or public hosting. The administrator scenario runner creates labelled scenario agents without changing manual agents. It covers enrollment, tenant isolation, both authentication flows, live policy, suspension, rotation and revocation. It is also available as `python -m poc.smoke` inside the agent container. Full protocol tracing and backup restore automation remain follow-up work. Compose/PostgreSQL/TLS smoke tests and browser acceptance must pass before treating the application as a verified first-class POC.
