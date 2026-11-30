# Governing software agent identity from approval to revocation

An agent can authenticate successfully and still be forbidden from taking the next action.

That is the distinction I wanted to make visible in a recent identity proof of concept: who approved an agent, how it proves its identity, what it is allowed to do, and what happens when that permission is withdrawn.

I started with a small certificate-backed OAuth lab and expanded it into two web workspaces. An operator manages agents for an organisation. An authority administrator reviews their enrollment and controls access. Behind the interface, separate services handle private keys, authority decisions and protected resources.

The purpose is to explore agent identity and access control. The application does not run an AI model or attempt to evaluate the quality of an agent's reasoning. It establishes the identity under which software acts and demonstrates how that identity is governed.

## Approval comes before access

The operator creates an agent, and the agent service generates its private key and certificate signing request. The authority receives the request, not the private key.

An administrator then approves the identity and its maximum permissions. The issued certificate binds a public key to an agent URI and carries an operation ceiling using a local certificate extension. Approval activates the agent.

This separates a claim from an approval. An operator requesting a permission is not the same as an authority granting it. Possessing a key is not, by itself, permission to act for an organisation.

The browser also stays outside the signing-key boundary. It asks the agent service to perform an operation; that service constructs and signs the request. Operators and administrators use their own browser sessions, separate from the agent credentials.

## Two paths to authentication

The POC supports dynamic registration. The agent signs a software statement containing its identity and requested client metadata. The authority verifies the certificate, signature and claims before assigning a client ID bound to the certificate fingerprint.

The agent then signs a separate assertion for the token endpoint. That assertion proves control of the key associated with the client. It is short-lived and protected against replay.

A second path uses the certificate to identify an approved agent without creating a client registration record. It follows a local trust-community convention modelled on section 8.1 of [UDAP JWT Client Authentication](https://www.udap.org/udap-jwt-client-auth.html).

This is not permission-free access. The certificate-only path still requires an approved identity, an active agent, an acceptable certificate and a scope request consistent with current policy.

## Permissions are checked again when the agent acts

For registered clients, permitted scopes come from the intersection of the certificate ceiling, registered permissions and live policy. For certificate-only clients, the intersection uses the certificate ceiling and live policy.

The difference matters because a signed certificate records an approval made at issuance time. It cannot tell the resource server that an administrator withdrew a permission five seconds ago.

The POC issues opaque tokens that expire after 60 seconds. The protected resource also consults the authority on every request, checking current agent status, certificate status and permissions.

That gives the demonstration a concrete sequence:

1. An agent obtains permission to read documents and create recommendations.
2. An administrator withdraws recommendation permission.
3. The existing token can still read a document, but creating a recommendation is denied.
4. Suspending the agent blocks both operations.
5. Revoking its certificate also blocks existing tokens associated with that credential.

The immediate effect is a consequence of those live checks. Certificate revocation alone does not automatically invalidate bearer tokens across an ecosystem.

There is a tradeoff: the authority becomes part of the resource request's availability path. If it cannot answer, access fails closed. That is a deliberate POC choice, and a production architecture would need an explicit latency, caching and revocation strategy.

## The interface should explain a decision

The most useful screen shows more than a successful token response. It shows the requested scopes, the certificate ceiling, the registration limit where applicable, current policy and the resulting allowed set.

The audit trail provides the corresponding action history. An operator can inspect their organisation's agents; the administrator can review the authority's decisions. Certificate rotation and revocation are visible lifecycle operations rather than background assumptions.

Even local HTTPS proved worth testing properly. A readiness probe exposed missing certificate extensions that a listening server and mocked HTTP tests had not revealed. Adding strict TLS handshake tests gave the certificate bootstrap a meaningful regression check.

## What I would carry forward

This remains a local POC with a fixed issuer, synthetic resources and a deliberately simple persistence model. It is not a UDAP conformance claim or a completed production deployment. External SSO, arbitrary certificate chains, industry revocation infrastructure and delegated user consent are separate integration work.

The architectural lesson is already useful: agent identity needs an approval model, key custody, explicit permissions and a credible withdrawal path.

If an organisation can demonstrate an agent obtaining access, it should also be able to demonstrate why that access was granted, who can change it, and how the change reaches the resource the agent is using.

For me, that is the more revealing agent identity demonstration: approve an agent, let it act, change its permissions, and explain the next decision.
