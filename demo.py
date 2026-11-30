"""In-process UDAP registration and client authentication lab."""
import base64
import math
import secrets
import time
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone

import jwt
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

REGISTER = "https://as.example.test/register"
TOKEN = "https://as.example.test/token"
AGENT = "https://trust.example.test/orgs/partner-a/agents/research"
READ = "documents.read"
RECOMMEND = "recommendations.create"
OPS = ObjectIdentifier("1.3.6.1.4.1.32473.1")  # Documentation-only enterprise number
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def mapping(value):
    require(isinstance(value, Mapping), "expected request mapping")


def string_field(value, field):
    result = value.get(field)
    require(isinstance(result, str) and bool(result.strip()), "invalid " + field)
    return result


def scopes_field(value):
    return set(string_field(value, "scope").split())


def keypair():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])


def builder(subject, issuer, public_key):
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .serial_number(x509.random_serial_number()).public_key(public_key)
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1)))


def authority():
    key = keypair()
    dn = name("Lab agent CA")
    cert = (builder(dn, dn, key.public_key())
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def enrol(ca_key, root, csr):
    require(csr.is_signature_valid, "invalid CSR")
    # Simulated trust-controller approval. All attributes come from the issuer.
    capabilities = (READ + " " + RECOMMEND).encode()
    der_utf8 = bytes([12, len(capabilities)]) + capabilities
    return (builder(name("Research agent"), root.subject, csr.public_key())
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(AGENT)]), False)
            .add_extension(x509.UnrecognizedExtension(OPS, der_utf8), False)
            .sign(ca_key, hashes.SHA256()))


def statement(key, cert, subject, audience, **metadata):
    now = int(time.time())
    claims = dict(iss=subject, sub=subject, aud=audience, iat=now, exp=now+90,
                  jti=secrets.token_hex(16), **metadata)
    der = cert.public_bytes(serialization.Encoding.DER)
    return jwt.encode(claims, key, algorithm="RS256",
                      headers={"x5c": [base64.b64encode(der).decode()]})


def certificate_ceiling(cert):
    raw = cert.extensions.get_extension_for_oid(OPS).value.value
    require(len(raw) >= 2 and raw[0] == 12 and raw[1] < 128 and raw[1] == len(raw)-2, "invalid ceiling")
    return set(raw[2:].decode().split())


class Server:
    def __init__(self, root):
        self.root = root
        self.revoked = set()
        self.policy = {AGENT: {READ, RECOMMEND}}
        self.seen = set()
        self.clients = {}
        self.by_uri = {}
        self.tokens = {}

    def verify(self, compact, audience):
        require(isinstance(compact, str) and bool(compact.strip()), "invalid assertion")
        header = jwt.get_unverified_header(compact)
        chain = header.get("x5c")
        require(header.get("alg") == "RS256" and isinstance(chain, list) and
                len(chain) == 1 and isinstance(chain[0], str) and bool(chain[0]),
                "unexpected signing profile")
        cert = x509.load_der_x509_certificate(base64.b64decode(header["x5c"][0], validate=True))
        cert.verify_directly_issued_by(self.root)
        now = datetime.now(timezone.utc)
        for item in [cert, self.root]:
            require(item.not_valid_before_utc <= now < item.not_valid_after_utc, "certificate expired")
        require(not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, "expected leaf")
        require(cert.serial_number not in self.revoked, "certificate revoked")
        claims = jwt.decode(compact, cert.public_key(), algorithms=["RS256"], audience=audience,
                            options={"strict_aud": True, "verify_iat": False,
                                     "verify_exp": False, "verify_nbf": False,
                                     "require": ["iss","sub","aud","iat","exp","jti"]})
        for field in ("iss", "sub", "jti"):
            string_field(claims, field)
        # Check types before timestamp arithmetic (bool is a subclass of int).
        for field in ("iat", "exp", "nbf"):
            if field in claims:
                value = claims[field]
                require(type(value) in (int, float) and
                        (not isinstance(value, float) or math.isfinite(value)), "invalid " + field)
        timestamp = time.time()
        if claims["iat"] > timestamp or claims.get("nbf", timestamp) > timestamp:
            raise jwt.ImmatureSignatureError("assertion not yet valid")
        if claims["exp"] <= timestamp:
            raise jwt.ExpiredSignatureError("assertion expired")
        require(claims["iss"] == claims["sub"] and 0 < claims["exp"]-claims["iat"] <= 300, "invalid claims")
        marker = (audience, claims["iss"], claims["jti"])
        require(marker not in self.seen, "assertion replay")
        self.seen.add(marker)
        return cert, claims

    def register(self, request):
        mapping(request)
        require(request.get("udap") == "1", "expected UDAP 1")
        compact = string_field(request, "software_statement")
        cert, claims = self.verify(compact, REGISTER)
        uri = claims["iss"]
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        require(uri in sans.get_values_for_type(x509.UniformResourceIdentifier), "URI mismatch")
        string_field(claims, "client_name")
        require(claims.get("grant_types") == ["client_credentials"] and
                claims.get("token_endpoint_auth_method") == "private_key_jwt", "unsupported metadata")
        requested = scopes_field(claims)
        require(requested and requested <= certificate_ceiling(cert) & self.policy.get(uri, set()),
                "invalid_scope")
        cid = self.by_uri.get(uri) or secrets.token_hex(12)
        record = (uri, cert.fingerprint(hashes.SHA256()), requested)
        response = {field: claims[field] for field in ("scope","grant_types","client_name","token_endpoint_auth_method")} | {
            "client_id": cid, "software_statement": compact}
        # Commit only after the complete record and response have been prepared.
        self.by_uri[uri] = cid
        self.clients[cid] = record
        return response

    def token(self, form, *, allow_unregistered=False):
        mapping(form)
        require(form.get("udap") == "1" and form.get("grant_type") == "client_credentials" and
                form.get("client_assertion_type") == ASSERTION_TYPE, "unsupported request")
        cert, claims = self.verify(string_field(form, "client_assertion"), TOKEN)
        if "client_id" in form:
            require(isinstance(form["client_id"], str) and form["client_id"] == claims["sub"],
                    "client_id mismatch")
        scopes = scopes_field(form)
        if allow_unregistered and claims["sub"] == "unregistered":
            # Local trust-community convention: iss and sub are both the reserved value.
            # The unique workload identity and its ceiling come from the verified leaf.
            sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            uris = sans.get_values_for_type(x509.UniformResourceIdentifier)
            require(len(uris) == 1 and uris[0].startswith("https://trust.example.test/orgs/"),
                    "unexpected certificate identity")
            uri = uris[0]
            allowed = certificate_ceiling(cert)
        else:
            require(claims["sub"] in self.clients, "unknown client")
            uri, fingerprint, registered = self.clients[claims["sub"]]
            require(cert.fingerprint(hashes.SHA256()) == fingerprint, "wrong certificate for client")
            allowed = registered & self.policy.get(uri, set())
        require(scopes and scopes <= allowed, "invalid_scope")
        token = secrets.token_urlsafe(32)
        self.tokens[token] = (uri, scopes, time.time()+60)
        return dict(access_token=token, token_type="Bearer", expires_in=60, scope=form["scope"])

    def documents(self, token):
        require(isinstance(token, str) and bool(token.strip()) and token in self.tokens, "access denied")
        uri, scopes, expiry = self.tokens[token]
        require(time.time() < expiry and READ in scopes & self.policy.get(uri, set()), "access denied")
        return ["example-policy.pdf"]


def expect_denial(label, action, expected):
    try:
        action()
    except (ValueError, InvalidSignature, jwt.InvalidTokenError) as exc:
        if expected is not None and str(exc) != expected:
            raise
        print("DENIED", label)
    else:
        raise RuntimeError("Unexpected success: " + label)


def main():
    ca_key, root = authority()
    agent_key = keypair()
    csr = x509.CertificateSigningRequestBuilder().subject_name(name("Agent")).sign(agent_key, hashes.SHA256())
    cert = enrol(ca_key, root, csr)
    server = Server(root)
    metadata = dict(client_name="Research agent", grant_types=["client_credentials"],
                    token_endpoint_auth_method="private_key_jwt", scope=READ+" "+RECOMMEND)

    def registration(leaf=cert, subject=AGENT):
        return dict(udap="1", software_statement=statement(agent_key, leaf, subject, REGISTER, **metadata))

    request = registration()
    client = server.register(request)["client_id"]
    print("REGISTERED", client)
    expect_denial("replayed registration", lambda: server.register(request), "assertion replay")
    expect_denial("different organisation URI", lambda: server.register(registration(subject=AGENT.replace("partner-a","partner-b"))), "URI mismatch")
    rogue_key, rogue_ca = authority()
    untrusted = enrol(rogue_key, rogue_ca, csr)
    expect_denial("untrusted issuer", lambda: server.register(registration(untrusted)), None)

    def token_form(scope):
        return dict(udap="1", grant_type="client_credentials", client_assertion_type=ASSERTION_TYPE,
                    client_assertion=statement(agent_key, cert, client, TOKEN), scope=scope)

    form = token_form(READ)
    bearer = server.token(form)["access_token"]
    print("READ", server.documents(bearer))
    expect_denial("replayed token assertion", lambda: server.token(form), "assertion replay")
    expect_denial("operation outside certificate", lambda: server.token(token_form("payments.execute")), "invalid_scope")
    server.policy[AGENT].remove(RECOMMEND)
    expect_denial("withdrawn recommendation permission", lambda: server.token(token_form(RECOMMEND)), "invalid_scope")
    print("READ after policy change", server.documents(server.token(token_form(READ))["access_token"]))
    fresh = Server(root)
    def direct(scope):
        form = token_form(scope)
        form["client_assertion"] = statement(agent_key, cert, "unregistered", TOKEN)
        return fresh.token(form, allow_unregistered=True)
    print("CERTIFICATE ONLY", fresh.documents(direct(READ)["access_token"]),
          "client records:", len(fresh.clients))
    expect_denial("certificate-only request beyond ceiling", lambda: direct("payments.execute"), "invalid_scope")
    fresh.revoked.add(cert.serial_number)
    expect_denial("revoked unregistered agent", lambda: direct(READ), "certificate revoked")
    server.revoked.add(cert.serial_number)
    expect_denial("revoked certificate requesting a new token", lambda: server.token(token_form(READ)), "certificate revoked")


if __name__ == "__main__":
    main()
