"""Real HTTPS acceptance walkthrough; creates explicitly labelled scenario agents."""
import os
import time
import httpx


def run(base='https://gateway', ca='/trust/ca.pem'):
    results = []
    def client(user):
        c = httpx.Client(base_url=base, verify=ca, timeout=30, trust_env=False)
        r = c.post('/api/login', json={'username': user, 'password': 'DemoPass!2026'})
        r.raise_for_status()
        c.headers['x-csrf'] = c.cookies['csrf']
        return c
    def check(label, response, status=200):
        if response.status_code != status:
            raise RuntimeError(f'{label}: expected {status}, got {response.status_code}: {response.text}')
        results.append({'scenario': label, 'outcome': 'passed'})
        return response.json()
    with client('admin') as admin, client('partner-a') as operator, client('partner-b') as other:
        created = check('operator enrollment', operator.post('/agent/create', json={
            'name': 'Scenario '+str(int(time.time())), 'scope': 'documents.read recommendations.create'}))
        provider = operator.get('/api/config').json()['provider']
        aid = created['id']
        endpoint = '/api/agents/'+aid+'/'
        op = '/agent/'+aid+'/'
        check('pending agent denied', operator.post(op+'token', json={'direct': True, 'scope': 'documents.read'}), 400)
        check('tenant isolation', other.post(endpoint+'rotation', json={'csr': ''}), 404)
        check('operator cannot approve', operator.post(endpoint+'approve', json={}), 403)
        check('admin approval', admin.post(endpoint+'approve', json={}))
        if provider == 'local':
            token = check('certificate-only authentication', operator.post(op+'token', json={'direct': True, 'scope':'documents.read'}))
            check('certificate-only resource access', operator.post(op+'documents', json={'token_handle': token['token_handle']}))
        check('client registration', operator.post(op+'register', json={'scope':'documents.read recommendations.create'}))
        token = check('registered authentication', operator.post(op+'token', json={'scope':'documents.read recommendations.create'}))
        check('recommendation authorization', operator.post(op+'recommendations', json={'token_handle':token['token_handle']}))
        check('excess scope denied', operator.post(op+'token', json={'scope':'payments.execute'}), 400)
        check('policy withdrawal', admin.post(endpoint+'policy', json={'scopes':['recommendations.create']}))
        check('existing token policy enforcement', operator.post(op+'documents', json={'token_handle':token['token_handle']}), 403)
        check('restore policy', admin.post(endpoint+'policy', json={'scopes':['documents.read','recommendations.create']}))
        check('suspend', admin.post(endpoint+'suspend', json={}))
        check('existing token suspended', operator.post(op+'documents', json={'token_handle':token['token_handle']}), 401)
        check('reactivate', admin.post(endpoint+'reactivate', json={}))
        check('restored access', operator.post(op+'documents', json={'token_handle':token['token_handle']}))
        check('rotation requested', operator.post(op+'rotate', json={}))
        check('rotation approved', admin.post(endpoint+'approve-rotation', json={}))
        check('replacement registration', operator.post(op+'register', json={'scope':'documents.read'}))
        check('old bearer revoked by rotation', operator.post(op+'documents', json={'token_handle':token['token_handle']}), 401)
        new = check('replacement authentication', operator.post(op+'token', json={'scope':'documents.read'}))
        records = operator.get('/api/agents').json()
        certificate = next(a for a in records if a['id']==aid)['certificates'][-1]
        check('explicit revocation', admin.post(endpoint+'revoke', json={'fingerprint':certificate['fingerprint']}))
        check('revoked bearer denied', operator.post(op+'documents', json={'token_handle':new['token_handle']}), 401)
    return results


if __name__ == '__main__':
    import json
    print(json.dumps(run(os.getenv('POC_URL','https://gateway')), indent=2))
