# Building a certificate-backed OAuth agent identity POC

An agent can hold a valid credential and still have no permission to read a document.

That distinction is easy to state and surprisingly easy to lose in a demo. A successful signature check becomes a green tick, a token appears, and the audience is left to assume the rest of the trust model works.

I built a certificate-backed OAuth proof of concept to make those decisions visible. An operator enrolls an agent. An authority approves its identity and permissions. The agent proves possession of its private key, obtains a short-lived token, and calls a protected resource. An administrator can then withdraw permission or revoke the credential and observe access fail.

The implementation uses React, TypeScript, FastAPI, PostgreSQL, Docker Compose, real X.509 certificates and signed JWTs. It explores ideas from UDAP while deliberately keeping its trust community small and explicit. It is an identity and access experiment for software agents, not an LLM runtime or a claim of UDAP conformance.

## The architecture and its trust boundaries

The application has two human workspaces and three backend services.

The operator workspace manages agents belonging to an organisation. It lets an operator submit enrollment, inspect issued certificates, select an authentication path, request tokens and exercise protected operations. The authority workspace handles approval, current permissions, suspension, reactivation and certificate revocation.

Separating those views matters. The person requesting a credential should not silently become the person approving it. The POC seeds two operator organisations and an authority administrator, then enforces organisation and role checks in the APIs. A hidden button would be insufficient: an operator must also be unable to call the administrator endpoint directly.

Behind the UI, the agent service owns the agent's signing operations. The authority service owns enrollment, issuance, registration, authentication and policy. The resource service serves synthetic documents and accepts recommendations.

```text
Operator browser                 Authority browser
       |                                |
       +----------- HTTPS gateway ------+
                         |
            +------------+------------+
            |                         |
       Agent service            Authority service
       private keys             issuer, clients, policy
            |                         |
            +--- signed requests -----+
            |
            +--- bearer token ---> Resource service
                                         |
                                         +--- introspection ---> Authority
```

The browser never receives an agent's private signing key. It asks the agent service to perform a specific operation. That service constructs and signs the request, then sends it over HTTP to the authority. This creates a real service boundary instead of calling a verification function inside the same process as the client.

The authority stores token hashes. The agent service stores its token copies and private keys encrypted, using a separate key volume. This is useful custody separation for a local experiment; it is not equivalent to hardware-backed, non-exportable key storage. The agent service remains a trusted component capable of using those keys.

PostgreSQL roles own separate service schemas. The current storage model is intentionally simple: each service persists a JSON state document and locks its row for transactional updates. That makes registration and replay decisions serial within that service. It also creates a throughput bottleneck, so I would replace it with normalised tables and explicit constraints before scaling the design.

Docker Compose packages the services, database, gateway and certificate bootstrap. Named volumes preserve identities and keys across restarts. A restart should not create a new trust community by accident.

The two resource operations give the demonstration something concrete to protect: `documents.read` and `recommendations.create`. They also let the UI show a more useful outcome than “authentication succeeded”: an agent may be able to read a policy document while being forbidden from creating a recommendation.

## Enrollment establishes identity and activates the agent

The lifecycle begins before OAuth registration.

An operator creates an agent, and the agent service generates an RSA private key and a certificate signing request, or CSR. The CSR proves possession of the corresponding private key. It does not prove that the requester is entitled to an organisation's identity or to any particular permission.

That approval belongs to the authority. The operator submits a name and requested scopes; the authority derives the agent identity URI from its organisation and agent records. An illustrative identity looks like this:

```text
https://trust.example.test/orgs/partner-a/agents/<agent-id>
```

The URI identifies the workload in this trust community. It is not an instruction to fetch an arbitrary identity document, and the POC does not implement identity discovery at that address.

An administrator reviews the enrollment and may approve or narrow the requested scope set. On approval, the authority issues a certificate containing the agent's public key, the approved URI in its Subject Alternative Name extension, and a custom extension containing the approved operation ceiling.

The ceiling is encoded as an ASN.1 UTF8String under a documentation-only OID. That encoding is a local agreement between this issuer and authority. It is not a universal X.509 permission format. A real deployment would need an organisation-owned OID, a published schema and defined validation rules.

Here, approval also activates the agent. There is no additional approval gate after registration. Keeping that choice explicit prevents an ambiguous status called “activated” from meaning three different things in the operator portal, authority database and token endpoint.

Enrollment, agent status, certificates and registration are separate concepts. An enrollment can be pending or rejected. An approved agent can later be suspended. A certificate can expire or be revoked. A client may be registered, or the agent may deliberately use the certificate-only path.

The certificate ceiling is also different from current policy. The certificate records what the issuer approved at issuance time. Current policy records what the authority permits now. An administrator can remove a permission immediately without pretending that an already signed certificate has changed.

That separation produces a useful limit: editing policy cannot manufacture a permission outside the certificate's ceiling. Expanding an agent's approved capability requires a credential lifecycle operation, rather than silently treating a broad policy setting as sufficient authority.

Human login is a separate mechanism. Operators and administrators use local accounts and browser sessions with secure HttpOnly cookies and CSRF checks. Those sessions authorise portal actions. They are not the agent's OAuth credentials and do not substitute for a signed client assertion.

## Registration and authentication use different signed statements

The registered path starts with a signed software statement. This is the central idea borrowed from [UDAP Dynamic Client Registration](https://www.udap.org/udap-dynamic-client-registration.html): the client supplies registration metadata in a JWT backed by its certificate, allowing the server to verify the signature and certificate trust before accepting the registration.

An illustrative payload is:

```json
{
  "iss": "https://trust.example.test/orgs/partner-a/agents/<agent-id>",
  "sub": "https://trust.example.test/orgs/partner-a/agents/<agent-id>",
  "aud": "https://localhost:8443/oauth/register",
  "iat": 1796000000,
  "exp": 1796000090,
  "jti": "<fresh-random-identifier>",
  "client_name": "Research agent",
  "grant_types": ["client_credentials"],
  "token_endpoint_auth_method": "private_key_jwt",
  "scope": "documents.read recommendations.create"
}
```

The example timestamps are illustrative. The running service creates fresh values for each statement. The JWT header carries `alg: RS256` and an `x5c` array containing the signing certificate.

The POC verifies the direct issuing CA, certificate validity, registered certificate status, JWT signature, audience, identity claims, lifetime and replay identifier. It checks the statement's identity against the approved agent and confirms that the requested scopes fit both the certificate ceiling and current policy.

Only after validation does it commit the client record. The resulting client ID is bound to the certificate fingerprint and registered scopes. Re-registering the same agent preserves its client ID.

Atomic registration is worth testing explicitly. In the original lab, a statement missing `client_name` could update the client record and then fail while constructing its response. The corrected flow validates required metadata and prepares the response before changing registration state. A rejected registration must not quietly change an existing client's access.

Token authentication uses a different JWT. Its issuer and subject are the assigned client ID, and its audience is the token endpoint. It proves control of the signing key for that client; it does not repeat the operator's browser login.

```text
grant_type=client_credentials
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<fresh-signed-JWT>
scope=documents.read
udap=1
```

If the request also supplies `client_id`, the POC requires it to match the signed identity. Ignoring a contradictory parameter would leave the request describing two clients at once.

Assertions last 90 seconds. Each request needs a fresh replay identifier; presenting a previously consumed assertion fails. Replay state is persisted transactionally, so restarting the application does not deliberately reset this protection. A verified assertion may remain consumed even when later request validation fails, so correcting metadata requires signing a new statement.

The second path skips dynamic registration. [UDAP JWT Client Authentication section 8.1](https://www.udap.org/udap-jwt-client-auth.html) describes an option for trust communities that can determine an unregistered client's identity and privileges from certificate attributes and define a reserved subject value. This POC uses a local convention in which both issuer and subject are `unregistered`.

The certificate still resolves to an approved, active agent. The service checks its signing key, status, ceiling and live policy. No client registration record is created for that path. Skipping registration therefore removes one lifecycle record; it does not remove identity approval or authorisation checks.

## Authorisation remains live after a token is issued

Successful authentication answers whether the agent has presented an acceptable identity proof. The scope decision answers which operations that agent may perform.

For a registered client, the request must fit this intersection:

```text
certificate ceiling ∩ registered scopes ∩ current policy
```

For the certificate-only path, it must fit:

```text
certificate ceiling ∩ current policy
```

The requested set must be nonempty and entirely contained in the applicable intersection. The POC rejects an excessive request rather than silently reducing it. Active agent status and certificate validity are additional gates, not extra scopes.

The decision view exposes the requested scopes, certificate ceiling, registration limit where applicable, current policy and resulting allowed set. This makes a denial explainable. A cryptographically valid certificate with an excessive scope request should produce a different explanation from an unknown signing certificate.

The authority then issues an opaque bearer token valid for 60 seconds. The JWT used for client authentication and the bearer token used for resource access are different artifacts. The first proves the client's control of a key. The second is a temporary credential that anyone possessing it can present during its validity period.

The resource service asks the authority about the token on every request. The POC uses its own authenticated introspection endpoint; it does not claim to implement every detail of a standard introspection profile. The authority resolves the token hash and checks expiry, current agent status, the associated certificate and live permissions.

Consider this demonstration. A token initially permits both document reading and recommendation creation. The administrator removes `recommendations.create` from live policy. The existing token still permits document reading, but a recommendation request fails. A new request for both scopes also fails.

Suspending the agent blocks resource access with existing tokens and prevents new token issuance. Reactivation restores eligibility, subject to the remaining checks. Revoking the certificate makes tokens tied to that certificate unusable and cannot be reversed by reactivating the agent.

Those effects come from the resource-time checks. Revoking a certificate does not magically recall bearer tokens from other systems. A resource server that checks only token expiry would have different behaviour. The POC makes its immediate-denial policy explicit by consulting the authority on every request.

The tradeoff is availability and latency. If the authority cannot answer, resource access fails closed. A production design would need to decide whether to retain this model, cache decisions for a bounded interval, distribute revocation events, or accept short periods of stale access. Each choice changes the meaning of “immediate revocation.”

Rotation exercises the same dependency chain. The operator generates a replacement key and CSR; an administrator approves a new certificate. Registered agents re-register with it while retaining their client ID. Certificate-only agents authenticate with it. After successful replacement, the flow revokes older certificates. The sequence is retryable, but it is not a distributed atomic transaction across both services.

## Making the demonstration operationally credible

The most useful demonstration has a failure path that an audience can inspect.

I use separate browser profiles for operator and administrator sessions. The operator submits enrollment; the administrator approves it; the operator performs a protected action. Then the administrator changes policy, suspends the agent or revokes its certificate, and the operator retries the same resource action.

The audit trail provides a second view of those decisions. It records actions, outcomes, organisation context where available, correlation identifiers and scope information. The operator-facing views are organisation-scoped. Raw signing assertions and bearer tokens are excluded from ordinary audit entries, while token reveal is an explicit owning-operator action.

The automated scenario runner creates labelled test agents and exercises enrollment, tenant isolation, both authentication paths, permission withdrawal, suspension, rotation and revocation. These agents are separate from manually created demonstration agents, making repeat runs easier to understand.

For local startup, the basic commands are:

```powershell
docker compose up --build -d
docker compose cp authority:/trust/ca.pem ./poc-transport-ca.crt
Import-Certificate -FilePath ./poc-transport-ca.crt -CertStoreLocation Cert:\CurrentUser\Root
```

The gateway is available at `https://localhost:8443`. Trusting the generated transport CA is an explicit local setup step. The agent-issuing CA is separate, so repairing browser or service TLS does not require replacing agent identities.

That distinction became useful during development. The authority started successfully, but its readiness check failed with `Missing Authority Key Identifier`. The HTTPS server was listening; the client correctly rejected the certificate profile.

The original generated transport certificates omitted extensions required by the strict verifier. Python's [SSL documentation](https://docs.python.org/3/library/ssl.html#ssl.create_default_context) describes the stricter verification flags enabled by default since Python 3.13. The correction added the CA key usage and identifiers, plus server certificate key usage, authority identifiers and server-auth extended key usage.

The regression test now performs real TLS handshakes against every service certificate, checking both the service hostname and `localhost`. It also verifies that legacy transport certificates are replaced and compliant certificates survive subsequent bootstrap runs unchanged. A mocked HTTP test alone would not have found that defect.

The current local suite passes 19 tests, including authority HTTP checks, a cross-service lifecycle test with isolated in-memory storage, and the TLS regression. That is distinct from verifying the deployed Compose stack: PostgreSQL persistence, container networking and browser acceptance still require their runtime checks. The repository includes an HTTPS smoke runner and a browser acceptance test for that next layer.

There are deliberate limits. This POC uses a fixed issuer and direct certificate trust. It does not implement arbitrary chain building, CRL or OCSP integration, external SSO, user delegation or discovery metadata. An optional PingFederate adapter has since been added for registered-client provisioning and PF-issued tokens; its licensed-runtime acceptance remains to be completed. The lifecycle described here uses the local provider. Local demo accounts and secrets need a different deployment design before public exposure. The row-locked JSON persistence model also needs replacement before concurrent production use.

What the experiment does provide is a visible chain of decisions: who approved the agent, which key it controls, which certificate binds that key to an identity, which permissions were registered, what policy allows now, and why a resource request succeeds or fails.

That chain is the part I want an agent identity demo to explain. Issuing a token is one step. Keeping its authority understandable throughout the credential lifecycle is the more interesting engineering problem.
