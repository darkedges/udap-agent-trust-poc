"""Authority HTTP tests with isolated in-memory persistence; Compose smoke tests use real storage."""
import copy
import unittest
from contextlib import contextmanager
from unittest.mock import patch
from fastapi.testclient import TestClient
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
import demo as d
from poc import app as a


class AuthorityHTTPTests(unittest.TestCase):
    def setUp(self):
        self.state = a.initial()
        @contextmanager
        def transaction():
            yield self.state
        self.patches = [patch.object(a, 'transaction', transaction), patch.object(a, 'SECRET', 'test-secret')]
        self.rootkey, self.root = d.authority()
        self.patches.append(patch.object(a, 'issuer', lambda: (self.rootkey, self.root)))
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        self.operator = self.login('partner-a')
        self.admin = self.login('admin')
        self.other = self.login('partner-b')
        self.key = d.keypair()
        csr = x509.CertificateSigningRequestBuilder().subject_name(d.name('Test')).sign(self.key, hashes.SHA256())
        response = self.operator.post('/api/enrollments', json=dict(name='Test', scope=d.READ+' '+d.RECOMMEND,
            csr=csr.public_bytes(serialization.Encoding.PEM).decode()))
        self.assertEqual(200, response.status_code, response.text)
        self.aid = response.json()['id']
        response = self.admin.post('/api/agents/'+self.aid+'/approve', json={})
        self.assertEqual(200, response.status_code, response.text)
        self.agent = self.state['agents'][self.aid]
        self.cert = x509.load_pem_x509_certificate(self.agent['certificates'][0]['pem'].encode())

    def login(self, username):
        client = TestClient(a.app, base_url=a.PUBLIC)
        self.addCleanup(client.close)
        r = client.post('/api/login', json={'username':username,'password':'DemoPass!2026'})
        self.assertEqual(200, r.status_code, r.text)
        client.headers['x-csrf'] = client.cookies['csrf']
        return client

    def token(self, scope=d.READ, subject='unregistered'):
        assertion = d.statement(self.key,self.cert,subject,a.PUBLIC+'/oauth/token')
        form = dict(udap='1',grant_type='client_credentials',client_assertion_type=d.ASSERTION_TYPE,
                    client_assertion=assertion,scope=scope)
        return self.operator.post('/oauth/token',data=form), form

    def introspect(self, token):
        return self.admin.post('/internal/introspect',headers={'x-service-key':'test-secret'},json={'token':token}).json()

    def test_live_policy_suspension_and_revocation(self):
        r,_ = self.token()
        self.assertEqual(200,r.status_code,r.text)
        token = r.json()['access_token']
        self.assertTrue(self.introspect(token)['active'])
        self.admin.post('/api/agents/'+self.aid+'/policy',json={'scopes':[]})
        self.assertEqual([],self.introspect(token)['scopes'])
        self.assertEqual(400,self.token()[0].status_code)
        self.admin.post('/api/agents/'+self.aid+'/suspend',json={})
        self.assertFalse(self.introspect(token)['active'])
        self.admin.post('/api/agents/'+self.aid+'/reactivate',json={})
        self.admin.post('/api/agents/'+self.aid+'/revoke',json={'fingerprint':self.agent['certificates'][0]['fingerprint']})
        self.assertFalse(self.introspect(token)['active'])

    def test_registration_atomic_and_replay(self):
        metadata=dict(client_name='Test',scope=d.READ,grant_types=['client_credentials'],token_endpoint_auth_method='private_key_jwt')
        def request():
            return dict(udap='1',software_statement=d.statement(self.key,self.cert,self.agent['uri'],a.PUBLIC+'/oauth/register',**metadata))
        response=self.operator.post('/oauth/register',json=request())
        self.assertEqual(200,response.status_code,response.text)
        cid=response.json()['client_id']
        before=copy.deepcopy(self.state['clients'])
        del metadata['client_name']
        self.assertEqual(400,self.operator.post('/oauth/register',json=request()).status_code)
        self.assertEqual(before,self.state['clients'])
        r,form=self.token(subject=cid)
        self.assertEqual(200,r.status_code,r.text)
        self.assertEqual(400,self.operator.post('/oauth/token',data=form).status_code)

    def test_roles_csrf_and_tenant_isolation(self):
        self.assertEqual([],self.other.get('/api/agents').json())
        self.assertEqual(404,self.other.post('/api/agents/'+self.aid+'/rotation',json={}).status_code)
        self.assertEqual(403,self.operator.post('/api/agents/'+self.aid+'/policy',json={}).status_code)
        self.assertEqual(403,self.admin.post('/api/agents/'+self.aid+'/suspend',json={},headers={'x-csrf':'bad'}).status_code)
        self.assertEqual(403,self.operator.post('/internal/introspect',json={}).status_code)


if __name__=='__main__':
    unittest.main()
