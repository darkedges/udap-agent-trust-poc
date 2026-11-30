# PingFederate token issuer integration

This milestone adds an optional PF provider. It is an adapter, not native UDAP DCR: our authority validates the signed statement and provisions a PF OAuth client through the administrative API. PF independently authenticates the original client assertion and issues reference tokens. Local mode remains the default. Certificate-only authentication is deliberately rejected in PF mode.

## Trust and resource decisions

The public token endpoint in PF mode is `PUBLIC_URL/as/token.oauth2`. Nginx sends it to our authority's trust gate; only the authority can reach the unexposed PF runtime on its Compose network. Configure PF's base URL and token endpoint base URL to `PUBLIC_URL`. Client assertions retain that canonical audience when forwarded to PF. They are not re-signed, exchanged for a broker credential or sent from the browser.

The gate checks the approved agent, certificate, replay ID, registered key binding and scope intersection. Registration derives inline JWKS from the verified certificate, assigns a deterministic PF client ID, enables replay protection and verifies the resulting PF client configuration by read-back. PF registrations are stored separately from local registrations.

Issued PF tokens are introspected before delivery. Unexpected client identity, scopes or lifetime cause rejection. Only hashes of accepted tokens are recorded locally, with the original certificate binding. Every resource operation requires both PF introspection and live local trust checks. Suspension, scope withdrawal and certificate revocation therefore affect existing tokens. Unknown PF tokens, other providers' tokens, or an unavailable PF service do not fall back to local access. Reference tokens may become invalid when PF restarts; they are short-lived and can be requested again.

## Isolated stack setup

Docker engine access and licensed Ping Identity DevOps access are prerequisites. The override pins the published PF 13.1.5 Alpine image digest. It uses its own volume and exposes only the admin console on loopback port 10099. It does not modify existing PF demos.

Put DevOps account configuration in the ignored `.env` file. Create `.poc-data/pf-secrets` and `.poc-data/pf-trust`. Save the isolated PF administrator password as `admin-password`; generate a random introspection secret as `introspection-secret` in the secrets directory. Do not paste credentials into chat or commit these files.

Use the following Compose prefix for **every PF-mode command**:

```powershell
docker compose -f compose.yaml -f compose.pingfederate.yaml --profile pingfederate up -d pingfederate
```

Open the admin console at `https://localhost:10099`. Follow the image's initial administrator setup if required. Export the isolated instance's certificate/CA through the browser certificate viewer and verify its fingerprint against that local instance. Save its PEM trust chain as `.poc-data/pf-trust/ca.pem`. The trust chain and leaf must support strict Python TLS verification and include `pingfederate` as a valid server name because internal calls use that hostname. If the default PF certificate does not, configure an appropriate server certificate through the admin console before continuing. Never work around this by setting `verify=False` in the adapter.

Build and apply configuration using the adapter's trusted admin connection:

```powershell
docker compose -f compose.yaml -f compose.pingfederate.yaml --profile pingfederate build
docker compose -f compose.yaml -f compose.pingfederate.yaml --profile pingfederate run --rm --no-deps authority python -m poc.configure_pf
docker compose -f compose.yaml -f compose.pingfederate.yaml --profile pingfederate up -d
```

This configures the canonical server URL, two common scopes, a one-minute reference-token ATM, its client-credentials mapping, and a dedicated authenticated introspection client. The registration adapter provisions only the POC agent clients. Administrative credentials never reach the browser. The adapter currently needs a configuration-capable PF admin account; use this only with the isolated instance.

## Capability and acceptance checks

Before claiming a working PF integration, run:

```powershell
docker compose -f compose.yaml -f compose.pingfederate.yaml --profile pingfederate exec -e AUTHORIZATION_PROVIDER=local authority python -m unittest -v
docker compose -f compose.yaml -f compose.pingfederate.yaml --profile pingfederate exec agent python -m poc.smoke
```

The live smoke runner uses the real portal services, PF registration, PF token issuance and introspection. It covers current-policy changes, suspension, rotation, revocation and tenant isolation. In PF mode it omits the unsupported certificate-only success scenario. The UI displays the actual provider and canonical endpoint and disables the certificate-only choice.

Local unit tests use mocked PF responses for contract and boundary checks. They cannot establish that the release-specific administrative payloads, configuration schema, licensing, startup profile and token mapping work on the licensed runtime. Until the live capability test succeeds, this integration is **implemented but not runtime verified**. In particular, verify global scope configuration and client key settings against the running release's Admin API schema if it rejects a configuration payload. Do not silently relax trust or accept a different token format to get the demo working.

## Returning to local mode

Use the base `compose.yaml` without the override and set `AUTHORIZATION_PROVIDER=local`. Existing local registrations remain intact, but reselect an agent and obtain a new local token. PF client IDs and PF tokens are not migrated into local mode. Do not delete the shared database or credential volumes when switching providers.

Native PF registration-policy plugins, external PF DCR client storage, genuinely unregistered PF authentication and portal SSO are outside this milestone.
