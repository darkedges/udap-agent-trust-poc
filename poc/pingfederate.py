"""Server-side PF adapter. No local issuance fallback and no unverified TLS."""
import json
import os
import ssl
import time
from pathlib import Path
from urllib.parse import quote

import httpx
from fastapi import HTTPException
from jwt.algorithms import RSAAlgorithm

PROVIDER = os.getenv('AUTHORIZATION_PROVIDER', 'local')
if PROVIDER not in ('local', 'pingfederate'):
    raise RuntimeError('AUTHORIZATION_PROVIDER must be local or pingfederate')
ATM = 'udapReferenceATM'


def secret(name):
    filename = os.getenv(name+'_FILE')
    value = Path(filename).read_text().strip() if filename else os.getenv(name, '')
    if not value:
        raise HTTPException(503, 'Missing PF configuration: '+name)
    return value


class PingFederate:
    def call(self, path, *, admin=False, method='GET', **kwargs):
        base = os.getenv('PF_ADMIN_URL' if admin else 'PF_INTERNAL_URL',
                         'https://pingfederate:9999' if admin else 'https://pingfederate:9031')
        if not base.startswith('https://'):
            raise HTTPException(503, 'PF requires HTTPS')
        headers = kwargs.pop('headers', {})
        if admin:
            headers['X-XSRF-Header'] = 'PingFederate'
            kwargs['auth'] = (os.getenv('PF_ADMIN_USER', 'administrator'), secret('PF_ADMIN_PASSWORD'))
            path = '/pf-admin-api/v1'+path
        try:
            context = ssl.create_default_context(cafile=os.getenv('PF_CA_FILE', '/pf-trust/ca.pem'))
            with httpx.Client(verify=context, timeout=15, trust_env=False) as client:
                return client.request(method, base.rstrip('/')+path, headers=headers, **kwargs)
        except (httpx.HTTPError, OSError, ssl.SSLError):
            raise HTTPException(503, 'PingFederate unavailable or TLS trust not configured')

    def checked(self, response):
        if response.is_error:
            # Do not reflect PF bodies that could contain submitted credentials.
            raise HTTPException(502, 'PingFederate rejected request (HTTP '+str(response.status_code)+')')
        if response.status_code == 204:
            return {}
        try:
            return response.json()
        except ValueError:
            raise HTTPException(502, 'Invalid PingFederate response')

    def provision(self, cid, name, certificate, scopes):
        jwk = json.loads(RSAAlgorithm.to_jwk(certificate.public_key()))
        jwk.update(use='sig', alg='RS256')
        desired = dict(clientId=cid, name=name, enabled=True,
            clientAuth={'type': 'PRIVATE_KEY_JWT'}, jwksSettings={'jwks': json.dumps({'keys': [jwk]})},
            grantTypes=['CLIENT_CREDENTIALS'], enforceReplayPrevention=True,
            restrictScopes=True, restrictedScopes=sorted(scopes),
            defaultAccessTokenManagerRef={'id': ATM}, restrictToDefaultAccessTokenManager=True,
            bypassApprovalPage=True)
        path = '/oauth/clients/'+quote(cid, safe='')
        existing = self.call(path, admin=True)
        if existing.status_code != 404:
            self.checked(existing)
        # Deterministic ID + read-back make retries converge after ambiguous writes.
        try:
            response = self.call(path if existing.status_code != 404 else '/oauth/clients', admin=True,
                                 method='PUT' if existing.status_code != 404 else 'POST', json=desired)
            self.checked(response)
        except HTTPException:
            actual = self.call(path, admin=True)
            if actual.is_error or not self.matches(actual.json(), desired):
                raise
        actual = self.checked(self.call(path, admin=True))
        if not self.matches(actual, desired):
            raise HTTPException(502, 'PF client read-back does not match approved registration')

    @staticmethod
    def matches(actual, desired):
        for field in ('clientId', 'enabled', 'grantTypes', 'enforceReplayPrevention',
                      'restrictScopes', 'restrictedScopes', 'restrictToDefaultAccessTokenManager'):
            if actual.get(field) != desired[field]:
                return False
        try:
            return (actual['clientAuth']['type'] == 'PRIVATE_KEY_JWT' and
                    actual['defaultAccessTokenManagerRef']['id'] == ATM and
                    json.loads(actual['jwksSettings']['jwks']) == json.loads(desired['jwksSettings']['jwks']))
        except (KeyError, ValueError, TypeError):
            return False

    def introspect(self, token):
        return self.checked(self.call('/as/introspect.oauth2', method='POST',
            data={'token': token}, auth=('udap-resource', secret('PF_INTROSPECTION_SECRET'))))

    def issue(self, form, cid, scopes):
        # Pass the original client assertion unchanged. Only strip our local UDAP indicator.
        forwarded = {k: v for k, v in form.items() if k in
                     ('grant_type', 'client_assertion_type', 'client_assertion', 'scope', 'client_id')}
        response = self.call('/as/token.oauth2', method='POST', data=forwarded)
        if response.status_code in (400, 401):
            raise HTTPException(response.status_code, 'PF client authentication or scope rejected')
        result = self.checked(response)
        token = result.get('access_token')
        if not isinstance(token, str) or result.get('token_type', '').lower() != 'bearer':
            raise HTTPException(502, 'PF did not return a bearer access token')
        info = self.introspect(token)
        if (info.get('active') is not True or info.get('client_id') != cid or
                set(info.get('scope', '').split()) != scopes or
                not isinstance(info.get('exp'), (int, float)) or not time.time() < info['exp'] <= time.time()+65):
            raise HTTPException(502, 'PF token identity, lifetime or scope did not match request')
        return token, info['exp']

    def ready(self):
        config = self.checked(self.call('/.well-known/openid-configuration'))
        public = os.getenv('PUBLIC_URL', 'https://localhost:8443')
        if config.get('token_endpoint') != public+'/as/token.oauth2':
            raise HTTPException(503, 'PF canonical token endpoint does not match PUBLIC_URL')
        self.checked(self.call('/oauth/accessTokenManagers/'+ATM, admin=True))
