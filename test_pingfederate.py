"""PF adapter contract tests; these do not replace live PF acceptance."""
import json
import time
import unittest
import importlib.util
import os
from unittest.mock import patch
from fastapi import HTTPException
import httpx
import demo
from poc.pingfederate import PingFederate, ATM
from test_poc import AuthorityHTTPTests
from poc import app as authority


class AdapterTests(unittest.TestCase):
    def test_client_bound_only_to_certificate_key(self):
        _, root = demo.authority()
        adapter=PingFederate()
        records={}
        def call(path, **kwargs):
            if kwargs.get('method') in ('POST','PUT'):
                records['client']=kwargs['json']
                return httpx.Response(200,json=records['client'])
            return httpx.Response(200,json=records['client']) if records else httpx.Response(404)
        with patch.object(adapter,'call',side_effect=call):
            adapter.provision('udap-agent-test','Test',root,{'documents.read'})
            adapter.provision('udap-agent-test','Test',root,{'documents.read'})
        self.assertEqual('PRIVATE_KEY_JWT',records['client']['clientAuth']['type'])
        self.assertEqual(['CLIENT_CREDENTIALS'],records['client']['grantTypes'])
        self.assertTrue(records['client']['enforceReplayPrevention'])
        self.assertNotIn('jwksUrl',records['client']['jwksSettings'])

    def test_original_assertion_forwarded_and_introspected(self):
        adapter=PingFederate()
        form=dict(grant_type='client_credentials', client_assertion='original',
                  client_assertion_type='jwt',scope='documents.read',udap='1')
        with patch.object(adapter,'call',return_value=httpx.Response(200,json={'access_token':'raw','token_type':'Bearer'})) as call, patch.object(adapter,'introspect',return_value=dict(active=True,client_id='test',scope='documents.read',exp=time.time()+60)):
            raw,_=adapter.issue(form,'test',{'documents.read'})
        self.assertEqual('raw',raw)
        self.assertEqual('original',call.call_args.kwargs['data']['client_assertion'])
        self.assertNotIn('udap',call.call_args.kwargs['data'])

    def test_broader_scope_is_never_accepted(self):
        adapter=PingFederate()
        with patch.object(adapter,'call',return_value=httpx.Response(200,json={'access_token':'raw','token_type':'Bearer'})), patch.object(adapter,'introspect',return_value=dict(active=True,client_id='test',scope='documents.read recommendations.create',exp=time.time()+60)):
            with self.assertRaises(HTTPException):
                adapter.issue({},'test',{'documents.read'})

    def test_pf_mode_has_only_the_canonical_token_route(self):
        with patch.dict(os.environ, ROLE='authority'), patch('poc.pingfederate.PROVIDER','pingfederate'):
            spec=importlib.util.spec_from_file_location('pf_authority_routes','poc/app.py')
            module=importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        routes={r.path for r in module.app.routes}
        self.assertIn('/as/token.oauth2',routes)
        self.assertNotIn('/oauth/token',routes)


class PFBoundaryTests(AuthorityHTTPTests):
    def setUp(self):
        super().setUp()
        for target,value in [('PROVIDER','pingfederate'),('TOKEN_PATH','/as/token.oauth2')]:
            p=patch.object(authority,target,value);p.start();self.addCleanup(p.stop)

    # Run inherited local tests in their existing class, not against PF.
    test_live_policy_suspension_and_revocation = None
    test_registration_atomic_and_replay = None
    test_roles_csrf_and_tenant_isolation = None

    def test_pf_issuance_and_live_revocation(self):
        metadata=dict(client_name='PF Test',scope=demo.READ,grant_types=['client_credentials'],token_endpoint_auth_method='private_key_jwt')
        with patch.object(authority.pf,'provision'):
            response=self.operator.post('/oauth/register',json=dict(udap='1',software_statement=demo.statement(self.key,self.cert,self.agent['uri'],authority.PUBLIC+'/oauth/register',**metadata)))
        self.assertEqual(200,response.status_code,response.text)
        cid=response.json()['client_id']
        self.assertEqual({},self.state['clients'])
        assertion=demo.statement(self.key,self.cert,cid,authority.PUBLIC+'/as/token.oauth2')
        form=dict(udap='1',grant_type='client_credentials',client_assertion_type=demo.ASSERTION_TYPE,client_assertion=assertion,scope=demo.READ)
        with patch.object(authority.pf,'issue',return_value=('pf-real-token',time.time()+60)):
            response=self.operator.post('/oauth/token',data=form)  # route was registered at module import
        self.assertEqual(200,response.status_code,response.text)
        info=dict(active=True,client_id=cid,scope=demo.READ)
        with patch.object(authority.pf,'introspect',return_value=info):
            self.assertTrue(self.introspect('pf-real-token')['active'])
            self.admin.post('/api/agents/'+self.aid+'/suspend',json={})
            self.assertFalse(self.introspect('pf-real-token')['active'])
            self.assertFalse(self.introspect('unrecorded-token')['active'])

    def test_pf_outage_never_falls_back(self):
        cid='udap-agent-'+self.aid
        self.state['pf_clients']={cid:dict(agent=self.aid,scopes=[demo.READ],fingerprint=self.agent['certificates'][0]['fingerprint'])}
        assertion=demo.statement(self.key,self.cert,cid,authority.PUBLIC+'/as/token.oauth2')
        form=dict(udap='1',grant_type='client_credentials',client_assertion_type=demo.ASSERTION_TYPE,client_assertion=assertion,scope=demo.READ)
        with patch.object(authority.pf,'issue',side_effect=HTTPException(503,'PF unavailable')):
            response=self.operator.post('/oauth/token',data=form)
        self.assertEqual(503,response.status_code)
        self.assertEqual({},self.state['tokens'])

    def test_pf_mode_rejects_certificate_only(self):
        response,_=self.token()
        self.assertEqual(400,response.status_code)
        self.assertEqual({},self.state['tokens'])
