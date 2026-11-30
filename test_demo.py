"""Regression checks for the in-process lab. Run with python -m unittest -v."""
import base64
import copy
import json
import time
import unittest

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

import demo as d


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.root = d.authority()
        cls.key = d.keypair()
        cls.csr = x509.CertificateSigningRequestBuilder().subject_name(d.name("Agent")).sign(
            cls.key, hashes.SHA256())
        cls.cert = d.enrol(cls.ca_key, cls.root, cls.csr)

    def setUp(self):
        self.server = d.Server(self.root)

    def registration(self, **changes):
        metadata = dict(client_name="Agent", grant_types=["client_credentials"],
                        token_endpoint_auth_method="private_key_jwt", scope=d.READ)
        metadata.update(changes)
        metadata = {k: v for k, v in metadata.items() if v is not None}
        return dict(udap="1", software_statement=d.statement(
            self.key, self.cert, d.AGENT, d.REGISTER, **metadata))

    def register(self):
        return self.server.register(self.registration())["client_id"]

    def form(self, subject, scope=d.READ, cert=None):
        return dict(udap="1", grant_type="client_credentials", client_assertion_type=d.ASSERTION_TYPE,
                    scope=scope, client_assertion=d.statement(
                        self.key, cert or self.cert, subject, d.TOKEN))

    def signed(self, **changes):
        now = int(time.time())
        claims = dict(iss=d.AGENT, sub=d.AGENT, aud=d.REGISTER, iat=now, exp=now+90, jti="test")
        claims.update(changes)
        der = self.cert.public_bytes(serialization.Encoding.DER)
        # Sign raw JSON so encoder-side validation cannot mask server bugs.
        return jwt.api_jws.encode(json.dumps(claims).encode(), self.key, algorithm="RS256",
                                  headers={"x5c": [base64.b64encode(der).decode()]})

    def test_failed_registration_preserves_state_and_consumes_assertion(self):
        for existing in (False, True):
            with self.subTest(existing=existing):
                self.server = d.Server(self.root)
                if existing:
                    self.register()
                before = copy.deepcopy((self.server.clients, self.server.by_uri))
                request = self.registration(client_name=None, scope=d.RECOMMEND)
                with self.assertRaisesRegex(ValueError, "invalid client_name"):
                    self.server.register(request)
                self.assertEqual(before, (self.server.clients, self.server.by_uri))
                with self.assertRaisesRegex(ValueError, "assertion replay"):
                    self.server.register(request)

    def test_reregistration_keeps_id_and_updates_scopes(self):
        cid = self.register()
        response = self.server.register(self.registration(scope=d.RECOMMEND))
        self.assertEqual(cid, response["client_id"])
        self.assertEqual({d.RECOMMEND}, self.server.clients[cid][2])

    def test_bad_metadata_does_not_change_client(self):
        self.register()
        for field, values in {"client_name": [None, " ", 4, []],
                              "scope": [None, " ", 4, []],
                              "grant_types": [None, "client_credentials", []],
                              "token_endpoint_auth_method": [None, [], "secret"]}.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    before = copy.deepcopy((self.server.clients, self.server.by_uri))
                    with self.assertRaises(ValueError):
                        self.server.register(self.registration(**{field: value}))
                    self.assertEqual(before, (self.server.clients, self.server.by_uri))

    def test_optional_client_id_in_both_flows(self):
        for direct in (False, True):
            subject = "unregistered" if direct else self.register()
            for value in ("omitted", subject, "wrong", "", None, 7, []):
                with self.subTest(direct=direct, value=value):
                    form = self.form(subject)
                    if value != "omitted":
                        form["client_id"] = value
                    before = len(self.server.tokens)
                    if value in ("omitted", subject):
                        self.assertIn("access_token", self.server.token(form, allow_unregistered=direct))
                    else:
                        with self.assertRaisesRegex(ValueError, "client_id mismatch"):
                            self.server.token(form, allow_unregistered=direct)
                        self.assertEqual(before, len(self.server.tokens))

    def test_missing_request_fields_and_wrong_containers(self):
        for method, valid in ((self.server.register, self.registration()),
                              (self.server.token, self.form("unknown"))):
            for value in (None, [], "request", {}):
                with self.assertRaises(ValueError):
                    method(value)
            for field in valid:
                broken = valid.copy()
                del broken[field]
                with self.subTest(field=field), self.assertRaises(ValueError):
                    method(broken)

    def test_malformed_headers(self):
        for chain in (None, "a", [], [4], [""], ["a", "b"], ["%%%"], ["YQ=="]):
            token = jwt.encode({}, self.key, algorithm="RS256", headers={"x5c": chain})
            with self.subTest(chain=chain), self.assertRaises(ValueError):
                self.server.verify(token, d.REGISTER)

    def test_invalid_claim_types(self):
        for field, values in {"iss": ["", 4, []], "sub": ["", 4, []], "jti": ["", 4, []],
                              "iat": [True, "1", [], float("nan"), float("inf")],
                              "exp": [False, "1", [], float("nan"), float("inf")],
                              "nbf": [True, "1", [], float("nan"), float("inf")]}.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises((ValueError, jwt.InvalidTokenError)):
                    self.server.verify(self.signed(**{field: value}), d.REGISTER)

    def test_temporal_checks(self):
        now = time.time()
        for changes in ({"iat": now-100, "exp": now-10}, {"iat": now+30},
                        {"nbf": now+30}, {"exp": now+600}):
            with self.subTest(changes=changes), self.assertRaises((ValueError, jwt.InvalidTokenError)):
                self.server.verify(self.signed(**changes), d.REGISTER)

    def test_unknown_bearers(self):
        for value in (None, [], {}, 5, "", " ", "unknown"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "access denied"):
                self.server.documents(value)

    def test_malformed_token_scopes_create_no_token(self):
        cid = self.register()
        for value in (None, [], 5, "", " "):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.server.token(self.form(cid, scope=value))
            self.assertEqual({}, self.server.tokens)

    def test_invalid_signature(self):
        # Corrupt signature bytes without changing the signed header or payload.
        compact = self.signed()
        header, payload, signature = compact.split(".")
        raw = bytearray(jwt.utils.base64url_decode(signature))
        raw[0] ^= 1
        corrupted = ".".join((header, payload, jwt.utils.base64url_encode(bytes(raw)).decode()))
        with self.assertRaises(jwt.InvalidSignatureError):
            self.server.verify(corrupted, d.REGISTER)
        self.assertEqual(set(), self.server.seen)

    def test_existing_security_scenarios(self):
        # main fails on unexpected success or an unexpected denial reason.
        d.main()

    def test_wrong_certificate_binding(self):
        cid = self.register()
        other = d.enrol(self.ca_key, self.root, self.csr)
        with self.assertRaisesRegex(ValueError, "wrong certificate for client"):
            self.server.token(self.form(cid, cert=other))

    def test_withdrawn_policy_blocks_existing_bearer(self):
        bearer = self.server.token(self.form(self.register()))["access_token"]
        self.server.policy[d.AGENT].remove(d.READ)
        with self.assertRaisesRegex(ValueError, "access denied"):
            self.server.documents(bearer)


if __name__ == "__main__":
    unittest.main()
