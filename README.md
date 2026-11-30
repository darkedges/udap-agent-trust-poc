# Certificate-backed OAuth agents

Publishing articles for dev.to and LinkedIn are in [docs](docs/README.md).

For the HTTPS web POC with operator and authority workspaces, see [POC.md](POC.md). The original in-process lab remains available below.

For optional PingFederate token issuance through the registered-agent adapter, see [PINGFEDERATE.md](PINGFEDERATE.md). Real PF runtime acceptance is required before treating that integration as verified.

Run in Windows PowerShell with Python 3.11+ installed. From the extracted directory containing demo.py:

    py -3 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe demo.py

On macOS/Linux use python3 -m venv .venv and .venv/bin/python for both remaining commands. Each run starts clean. A denial with an unexpected reason or an unexpected success fails the run.

Run the regression suite with:

    .\.venv\Scripts\python.exe -m unittest -v

On macOS/Linux use `.venv/bin/python -m unittest -v`.

Registration validates required metadata and prepares its response before updating client records. A failed registration leaves the client records and URI-to-ID mapping unchanged. Replay tracking is separate: a verified assertion is marked as used even if subsequent endpoint validation rejects the request, so a corrected request needs a fresh assertion.

The token request may omit `client_id`. If supplied, it must exactly match the signed `iss` and `sub`; the local certificate-only profile uses `unregistered` for all three. Malformed inputs raise validation errors, and unknown bearer tokens are denied. JWT and certificate verification errors remain visible to the lab runner.

## What to inspect

The lab issues a fresh private CA and RSA signing key on each run. The agent generates its own key and signs a CSR. The issuer supplies an approved URI SAN and a demonstration-only X.509 extension containing an ASN.1 UTF8String with the operation ceiling. Organisation approval is a fixture. All keys and tokens stay in memory.

1. In main(), inspect registration() to see the registration body. The agent signs a statement containing its URI, the registration audience, requested scopes and client metadata. The leaf-only x5c is sufficient here because the server already has its direct issuing root.
2. Server.register validates the statement, certificate and scope ceiling and binds the client ID to the certificate fingerprint. A fresh registration for the same URI keeps the same ID.
3. token_form builds a separate JWT for the token endpoint, using the assigned ID. Server.token verifies it and intersects the request with registration and current policy.
4. The second, fresh server enables a local profile modelled on UDAP JWT Client Authentication section 8.1. The reserved iss/sub value is unregistered. Certificate attributes identify the organisation/agent and set token privileges. This path skips registration and has zero client records. The resource still checks live policy when reading a document.
5. Change READ or RECOMMEND or the policy mutation in main() to explore permission changes. Revoking a certificate blocks new tokens. Existing opaque tokens expire after 60 seconds and resource access also checks live entitlements. Revoking the certificate alone does not invalidate an already issued token.

## Scope and integration

This is an in-process protocol experiment using real X.509 and signed JWTs. Endpoints are modelled as Python methods. URLs identify audiences. There is no HTTP listener, discovery metadata, CRL/OCSP integration, production chain builder, persistent or shared replay store, customer delegation, PingFederate connection, or UDAP conformance claim. The fixed issuer signs only lab leaf certificates. The example OID must be replaced with an organisation-owned OID for deployment.

For a PingFederate spike start with dynamic registration, an external OAuth client datastore and a Client Registration Policy. Determine whether your version's plugin can validate the software statement and bind the extracted public key to the resulting private_key_jwt client. Exercise the actual registration and token endpoints. Verify which component rechecks certificate validity and revocation at token time. A stored public key can remain usable after its source certificate is revoked unless an enforcement point checks status. Treat the section 8.1 path as a separate authorisation-server integration.

## Specifications

- [UDAP Dynamic Client Registration](https://www.udap.org/udap-dynamic-client-registration.html)
- [UDAP JWT Client Authentication, including section 8.1](https://www.udap.org/udap-jwt-client-auth.html)
- [PingFederate Client Registration Policy and SDK sample](https://docs.pingidentity.com/pingfederate/12.3/administrators_reference_guide/pf_configuring_client_registration_policy_instance.html)
