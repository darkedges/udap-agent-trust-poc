"""Local POC services. Each role has its own PostgreSQL schema and TLS identity."""
import base64
import hashlib
import json
import os
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import httpx
import jwt
import psycopg
from psycopg.types.json import Jsonb
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
import demo as d
from poc.pingfederate import PROVIDER, PingFederate

pf = PingFederate()

ROLE = os.getenv('ROLE', 'authority')
PUBLIC = os.getenv('PUBLIC_URL', 'https://localhost:8443')
SECRET = os.getenv('SERVICE_SECRET', '')
app = FastAPI(title=f'Agent Trust / {ROLE}', version='0.1.0')
SCOPES = [d.READ, d.RECOMMEND]
TOKEN_PATH = '/as/token.oauth2' if PROVIDER == 'pingfederate' else '/oauth/token'

def registrations(state):
    return state['clients'] if PROVIDER == 'local' else state.setdefault('pf_clients', {})

def client_id(agent):
    return agent.get('pf_client_id') if PROVIDER == 'pingfederate' else agent['client_id']


def password(value, salt):
    return hashlib.scrypt(value.encode(), salt=salt.encode(), n=16384, r=8, p=1).hex()


def initial():
    state = dict(agents={}, clients={}, sessions={}, seen={}, tokens={}, audit=[], recommendations=[])
    state['users'] = {}
    for user, role, org in [('admin', 'admin', None), ('partner-a', 'operator', 'partner-a'),
                            ('partner-b', 'operator', 'partner-b')]:
        salt = secrets.token_hex(16)
        state['users'][user] = dict(role=role, org=org, salt=salt, password=password('DemoPass!2026', salt))
    return state


@contextmanager
def transaction():
    # One row lock serializes POC mutations, including replay checks. No in-memory authority state.
    with psycopg.connect(os.environ['DATABASE_URL']) as conn:
        conn.execute('CREATE TABLE IF NOT EXISTS schema_migrations (version int PRIMARY KEY)')
        conn.execute('CREATE TABLE IF NOT EXISTS state (id int PRIMARY KEY, data jsonb NOT NULL)')
        conn.execute('INSERT INTO schema_migrations VALUES (1) ON CONFLICT DO NOTHING')
        if not conn.execute('SELECT id FROM state WHERE id=1').fetchone():
            conn.execute('INSERT INTO state VALUES (1,%s) ON CONFLICT DO NOTHING', (Jsonb(initial()),))
        state = conn.execute('SELECT data FROM state WHERE id=1 FOR UPDATE').fetchone()[0]
        try:
            yield state
        except (HTTPException, ValueError, jwt.InvalidTokenError, InvalidSignature):
            # Persist replay consumption and denial audit even on rejected protocol requests.
            conn.execute('UPDATE state SET data=%s WHERE id=1', (Jsonb(state),))
            conn.commit()
            raise
        else:
            conn.execute('UPDATE state SET data=%s WHERE id=1', (Jsonb(state),))


def internal(request):
    if not SECRET or not secrets.compare_digest(request.headers.get('x-service-key', ''), SECRET):
        raise HTTPException(403, 'service authentication required')


def current(request, state, admin=False):
    token = request.cookies.get('session', '')
    session = state['sessions'].get(hashlib.sha256(token.encode()).hexdigest())
    if not session or session['expiry'] < time.time():
        raise HTTPException(401, 'sign in required')
    user = dict(state['users'][session['user']], name=session['user'])
    if admin and user['role'] != 'admin':
        raise HTTPException(403, 'administrator required')
    return user


def owned(state, aid, user):
    agent = state['agents'].get(aid)
    if not agent or (user['role'] != 'admin' and agent['org'] != user['org']):
        raise HTTPException(404, 'agent not found')
    return agent


def audit(state, request, action, outcome, **details):
    event = dict(id=secrets.token_hex(8), time=time.time(), action=action, outcome=outcome,
                 correlation_id=request.state.correlation, **details)
    state['audit'].append(event)


@app.middleware('http')
async def security(request, call_next):
    request.state.correlation = secrets.token_hex(12)
    if request.method not in ('GET', 'HEAD', 'OPTIONS') and request.cookies.get('session'):
        if request.headers.get('origin') not in (None, PUBLIC):
            return JSONResponse({'detail': 'origin rejected'}, status_code=403)
        if not request.cookies.get('csrf') or request.headers.get('x-csrf') != request.cookies.get('csrf'):
            return JSONResponse({'detail': 'CSRF rejected'}, status_code=403)
    response = await call_next(request)
    response.headers['X-Correlation-ID'] = request.state.correlation
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


@app.exception_handler(ValueError)
@app.exception_handler(jwt.InvalidTokenError)
@app.exception_handler(InvalidSignature)
async def invalid(request, exc):
    return JSONResponse(dict(error='invalid_request', detail=str(exc),
                             correlation_id=request.state.correlation), status_code=400)


@app.get('/health')
def health():
    with transaction():
        pass
    if ROLE == 'authority' and PROVIDER == 'pingfederate':
        pf.ready()
    return {'status': 'ready', 'role': ROLE, 'provider': PROVIDER}


def remote(path, request=None, method='GET', **kwargs):
    headers = {'x-service-key': SECRET}
    if request:
        headers.update({k: request.headers[k] for k in ('cookie', 'x-csrf', 'origin') if k in request.headers})
    try:
        with httpx.Client(verify='/trust/ca.pem', timeout=15, trust_env=False) as client:
            response = client.request(method, 'https://authority:8000'+path, headers=headers, **kwargs)
        if response.is_error:
            raise HTTPException(response.status_code, response.json())
        return response.json()
    except httpx.HTTPError:
        raise HTTPException(503, 'authority unavailable')


def user_remote(request):
    return remote('/internal/session', request)


def issuer():
    key = serialization.load_pem_private_key(Path('/issuer/key.pem').read_bytes(), None)
    cert = x509.load_pem_x509_certificate(Path('/issuer/cert.pem').read_bytes())
    return key, cert


def verify(state, compact, audience):
    _, root = issuer()
    cert, claims = d.Server(root).verify(compact, audience)
    now = time.time()
    state['seen'] = {k: v for k, v in state['seen'].items() if v > now}
    marker = hashlib.sha256(json.dumps([audience, cert.fingerprint(hashes.SHA256()).hex(),
                                       claims['iss'], claims['jti']]).encode()).hexdigest()
    d.require(marker not in state['seen'], 'assertion replay')
    state['seen'][marker] = claims['exp']
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    for aid, agent in state['agents'].items():
        if any(c['fingerprint'] == fingerprint and not c['revoked'] for c in agent['certificates']):
            d.require(agent['status'] == 'active', 'agent inactive')
            return aid, agent, cert, claims
    raise ValueError('certificate revoked or unknown')


def certificate_record(cert):
    return dict(pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
                fingerprint=cert.fingerprint(hashes.SHA256()).hex(), serial=str(cert.serial_number),
                expiry=cert.not_valid_after_utc.timestamp(), revoked=False)


if ROLE == 'authority':
    @app.get('/api/config')
    def configuration():
        return dict(provider=PROVIDER, issuer=PUBLIC, token_endpoint=PUBLIC+TOKEN_PATH,
                    certificate_only=PROVIDER == 'local')

    @app.post('/api/login')
    async def login(request: Request):
        body = await request.json()
        with transaction() as state:
            name = body.get('username', '')
            attempts = state.setdefault('attempts', {})
            bucket = attempts.setdefault(request.client.host, [])
            bucket[:] = [t for t in bucket if t > time.time()-60]
            if len(bucket) >= 10:
                raise HTTPException(429, 'try again in one minute')
            bucket.append(time.time())
            user = state['users'].get(name)
            if not user or not secrets.compare_digest(password(body.get('password', ''), user['salt']), user['password']):
                raise HTTPException(401, 'invalid credentials')
            token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
            state['sessions'][hashlib.sha256(token.encode()).hexdigest()] = dict(user=name, expiry=time.time()+28800)
        response = JSONResponse({'name': name, 'role': user['role'], 'org': user['org']})
        response.set_cookie('session', token, secure=True, httponly=True, samesite='strict', max_age=28800)
        response.set_cookie('csrf', csrf, secure=True, samesite='strict', max_age=28800)
        return response

    @app.get('/api/me')
    @app.get('/internal/session')
    def me(request: Request):
        with transaction() as state:
            user = current(request, state)
            return {k: user[k] for k in ('name', 'role', 'org')}

    @app.post('/api/logout')
    def logout(request: Request):
        with transaction() as state:
            state['sessions'].pop(hashlib.sha256(request.cookies.get('session', '').encode()).hexdigest(), None)
        response = JSONResponse({'ok': True})
        response.delete_cookie('session')
        response.delete_cookie('csrf')
        return response

    @app.get('/api/agents')
    def agents(request: Request):
        with transaction() as state:
            user = current(request, state)
            return [dict(a, id=aid, client_id=client_id(a), provider=PROVIDER) for aid, a in state['agents'].items()
                    if user['role'] == 'admin' or a['org'] == user['org']]

    @app.post('/api/enrollments')
    async def enrollment(request: Request):
        body = await request.json()
        with transaction() as state:
            user = current(request, state)
            d.require(user['role'] == 'operator', 'operator required')
            d.string_field(body, 'name')
            scopes = d.scopes_field(body)
            d.require(scopes <= set(SCOPES), 'invalid_scope')
            csr = x509.load_pem_x509_csr(body['csr'].encode())
            d.require(csr.is_signature_valid, 'invalid CSR')
            aid = secrets.token_hex(12)
            state['agents'][aid] = dict(name=body['name'], org=user['org'], status='pending',
                uri=f'https://trust.example.test/orgs/{user["org"]}/agents/{aid}', requested=sorted(scopes),
                policy=[], certificates=[], csr=body['csr'], reason='', client_id=None)
            audit(state, request, 'enrollment submitted', 'pending', agent=aid, org=user['org'], actor=user['name'])
            return {'id': aid}

    @app.post('/api/agents/{aid}/{action}')
    async def manage(aid: str, action: str, request: Request):
        body = await request.json()
        with transaction() as state:
            user = current(request, state)
            agent = owned(state, aid, user)
            if action == 'rotation':
                d.require(user['role'] == 'operator' and agent['status'] == 'active', 'active operator agent required')
                csr = x509.load_pem_x509_csr(body['csr'].encode())
                d.require(csr.is_signature_valid, 'invalid CSR')
                d.require('rotation_csr' not in agent, 'rotation already pending')
                agent['rotation_csr'] = body['csr']
            elif action == 'complete-rotation':
                _, verified, cert, _ = verify(state, body['assertion'], PUBLIC+'/rotation')
                d.require(verified is agent and user['role'] == 'operator', 'wrong agent')
                fingerprint = cert.fingerprint(hashes.SHA256()).hex()
                d.require(fingerprint == agent['certificates'][-1]['fingerprint'], 'expected replacement certificate')
                for old in agent['certificates'][:-1]:
                    old['revoked'] = True
            else:
                current(request, state, admin=True)
                if action in ('approve', 'approve-rotation'):
                    rotate = action == 'approve-rotation'
                    d.require(rotate or agent['status'] == 'pending', 'enrollment not pending')
                    if rotate:
                        d.require(agent['status'] == 'active' and 'rotation_csr' in agent, 'rotation not pending on active agent')
                    scopes = set(body.get('scopes', agent['requested']))
                    d.require(scopes and scopes <= set(agent['requested']), 'invalid_scope')
                    csr = x509.load_pem_x509_csr((agent['rotation_csr'] if rotate else agent['csr']).encode())
                    key, root = issuer()
                    ceiling = ' '.join(sorted(scopes)).encode()
                    cert = (d.builder(d.name(agent['name']), root.subject, csr.public_key())
                            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(agent['uri'])]), False)
                            .add_extension(x509.UnrecognizedExtension(d.OPS, bytes([12, len(ceiling)])+ceiling), False)
                            .sign(key, hashes.SHA256()))
                    agent['certificates'].append(certificate_record(cert))
                    agent['status'] = 'active'
                    agent['policy'] = sorted(scopes)
                    if rotate:
                        del agent['rotation_csr']
                elif action == 'reject':
                    d.require(agent['status'] == 'pending', 'enrollment not pending')
                    agent['status'] = 'rejected'
                elif action == 'suspend':
                    d.require(agent['status'] == 'active', 'agent not active')
                    agent['status'] = 'suspended'
                elif action == 'reactivate':
                    d.require(agent['status'] == 'suspended', 'agent not suspended')
                    agent['status'] = 'active'
                elif action == 'policy':
                    scopes = set(body.get('scopes', []))
                    d.require(scopes <= set(SCOPES), 'invalid_scope')
                    agent['policy'] = sorted(scopes)
                elif action == 'revoke':
                    matches = [c for c in agent['certificates'] if c['fingerprint'] == body.get('fingerprint')]
                    d.require(bool(matches), 'certificate not found')
                    matches[0]['revoked'] = True
                else:
                    raise HTTPException(404, 'unknown action')
                agent['reason'] = body.get('reason', '')
            audit(state, request, action, 'success', agent=aid, org=agent['org'], actor=user['name'])
            return {'ok': True}

    @app.get('/api/audit')
    def events(request: Request):
        with transaction() as state:
            user = current(request, state)
            return [e for e in reversed(state['audit']) if user['role'] == 'admin' or e.get('org') == user['org']][-500:]

    @app.post('/oauth/register')
    async def register(request: Request):
        body = await request.json()
        with transaction() as state:
            try:
                d.require(body.get('udap') == '1', 'expected UDAP 1')
                aid, agent, cert, claims = verify(state, d.string_field(body, 'software_statement'), PUBLIC+'/oauth/register')
                d.require(claims['iss'] == agent['uri'], 'URI mismatch')
                d.string_field(claims, 'client_name')
                d.require(claims.get('grant_types') == ['client_credentials'] and
                          claims.get('token_endpoint_auth_method') == 'private_key_jwt', 'unsupported metadata')
                scopes = d.scopes_field(claims)
                d.require(scopes <= d.certificate_ceiling(cert) & set(agent['policy']), 'invalid_scope')
                cid = ('udap-agent-'+aid) if PROVIDER == 'pingfederate' else (agent['client_id'] or secrets.token_hex(12))
                if PROVIDER == 'pingfederate':
                    pf.provision(cid, claims['client_name'], cert, scopes)
                response = dict(client_id=cid, scope=claims['scope'], grant_types=['client_credentials'],
                                token_endpoint_auth_method='private_key_jwt', client_name=claims['client_name'])
                registrations(state)[cid] = dict(agent=aid, fingerprint=cert.fingerprint(hashes.SHA256()).hex(), scopes=sorted(scopes))
                agent['pf_client_id' if PROVIDER == 'pingfederate' else 'client_id'] = cid
                response['provider'] = PROVIDER
                audit(state, request, 'registration', 'allowed', agent=aid, org=agent['org'], scopes=sorted(scopes), provider=PROVIDER)
                return response
            except HTTPException as exc:
                audit(state, request, 'PF registration', 'denied', reason=str(exc.detail), provider=PROVIDER)
                raise
            except (ValueError, jwt.InvalidTokenError, InvalidSignature) as exc:
                audit(state, request, 'registration', 'denied', reason=str(exc))
                raise

    @app.post(TOKEN_PATH)
    async def token(request: Request):
        form = dict(await request.form())
        with transaction() as state:
            decision = None
            aid = None
            try:
                d.require(form.get('udap') == '1' and form.get('grant_type') == 'client_credentials' and
                          form.get('client_assertion_type') == d.ASSERTION_TYPE, 'unsupported request')
                aid, agent, cert, claims = verify(state, d.string_field(form, 'client_assertion'), PUBLIC+TOKEN_PATH)
                d.require('client_id' not in form or form['client_id'] == claims['sub'], 'client_id mismatch')
                allowed = d.certificate_ceiling(cert) & set(agent['policy'])
                registered = None
                d.require(PROVIDER == 'local' or claims['sub'] != 'unregistered', 'certificate-only authentication is unavailable in PF mode')
                if claims['sub'] != 'unregistered':
                    client = registrations(state).get(claims['sub'])
                    d.require(client and client['agent'] == aid and client['fingerprint'] == cert.fingerprint(hashes.SHA256()).hex(), 'unknown client or wrong certificate')
                    registered = client['scopes']
                    allowed &= set(registered)
                scopes = d.scopes_field(form)
                decision = dict(requested=sorted(scopes), ceiling=sorted(d.certificate_ceiling(cert)),
                                registered=registered, policy=agent['policy'], allowed=sorted(allowed))
                d.require(scopes <= allowed, 'invalid_scope')
                raw, expiry = pf.issue(form, claims['sub'], scopes) if PROVIDER == 'pingfederate' else (secrets.token_urlsafe(32), time.time()+60)
                state['tokens'][hashlib.sha256(raw.encode()).hexdigest()] = dict(agent=aid, scopes=sorted(scopes),
                    fingerprint=cert.fingerprint(hashes.SHA256()).hex(), expiry=expiry, provider=PROVIDER, client_id=claims['sub'])
                audit(state, request, 'authentication', 'allowed', agent=aid, org=agent['org'], decision=decision)
                return dict(access_token=raw, token_type='Bearer', expires_in=max(0, int(expiry-time.time())), scope=form['scope'], decision=decision, provider=PROVIDER, issuer=PUBLIC)
            except HTTPException as exc:
                audit(state, request, 'PF authentication', 'denied', reason=str(exc.detail), provider=PROVIDER,
                      agent=aid, org=state['agents'][aid]['org'] if aid else None)
                raise
            except (ValueError, jwt.InvalidTokenError, InvalidSignature) as exc:
                audit(state, request, 'authentication', 'denied', reason=str(exc), decision=decision,
                      agent=aid, org=state['agents'][aid]['org'] if aid else None)
                raise

    @app.post('/internal/introspect')
    async def introspect(request: Request):
        internal(request)
        body = await request.json()
        with transaction() as state:
            token = state['tokens'].get(hashlib.sha256(body.get('token', '').encode()).hexdigest())
            if not token or token.get('provider', 'local') != PROVIDER:
                return {'active': False, 'reason': 'unknown token'}
            if PROVIDER == 'pingfederate':
                info = pf.introspect(body['token'])
                if info.get('active') is not True or info.get('client_id') != token['client_id'] or set(info.get('scope', '').split()) != set(token['scopes']):
                    return {'active': False, 'reason': 'PF token is inactive or inconsistent'}
            agent = state['agents'][token['agent']]
            valid = any(c['fingerprint'] == token['fingerprint'] and not c['revoked'] and c['expiry'] > time.time()
                        for c in agent['certificates'])
            active = valid and agent['status'] == 'active' and token['expiry'] > time.time()
            required = body.get('required_scope')
            effective = sorted(set(token['scopes']) & set(agent['policy']))
            audit(state, request, 'resource authorization', 'allowed' if active and required in effective else 'denied',
                  agent=token['agent'], org=agent['org'], required_scope=required,
                  token_scopes=token['scopes'], policy=agent['policy'], effective=effective)
            return dict(active=active, org=agent['org'], agent=token['agent'],
                        scopes=sorted(set(token['scopes']) & set(agent['policy'])), reason='' if active else 'expired, suspended or revoked')


def vault():
    path = Path('/keys/master.key')
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(Fernet.generate_key())
        path.chmod(0o600)
    return Fernet(path.read_bytes())


def generate():
    key = d.keypair()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    csr = x509.CertificateSigningRequestBuilder().subject_name(d.name('Agent')).sign(key, hashes.SHA256())
    return vault().encrypt(pem).decode(), csr.public_bytes(serialization.Encoding.PEM).decode()


if ROLE == 'agent':
    @app.post('/agent/scenarios')
    def scenarios(request: Request):
        user = user_remote(request)
        if user['role'] != 'admin':
            raise HTTPException(403, 'administrator required')
        from poc.smoke import run
        return run()

    @app.post('/agent/create')
    async def create(request: Request):
        user = user_remote(request)
        body = await request.json()
        encrypted, csr = generate()
        result = remote('/api/enrollments', request, 'POST', json=dict(body, csr=csr))
        with transaction() as state:
            state['agents'][result['id']] = dict(org=user['org'], key=encrypted, tokens={})
        return result

    @app.post('/agent/{aid}/{action}')
    async def operate(aid: str, action: str, request: Request):
        user = user_remote(request)
        body = await request.json()
        agents = remote('/api/agents', request)
        public = next((a for a in agents if a['id'] == aid), None)
        if not public or user['role'] != 'operator':
            raise HTTPException(404, 'agent not found')
        with transaction() as state:
            local = owned(state, aid, user)
            if action == 'rotate':
                encrypted, csr = generate()
                remote('/api/agents/'+aid+'/rotation', request, 'POST', json={'csr': csr})
                local['next_key'] = encrypted
                return {'status': 'awaiting approval'}
            certificates = public['certificates']
            d.require(bool(certificates), 'no certificate issued')
            latest = certificates[-1]
            using_next = 'next_key' in local and len(certificates) > 1 and 'rotation_csr' not in public
            private = serialization.load_pem_private_key(vault().decrypt(
                (local['next_key'] if using_next else local['key']).encode()), None)
            cert = x509.load_pem_x509_certificate(latest['pem'].encode())
            scope = body.get('scope', d.READ)
            if action == 'register':
                assertion = d.statement(private, cert, public['uri'], PUBLIC+'/oauth/register',
                    client_name=public['name'], grant_types=['client_credentials'],
                    token_endpoint_auth_method='private_key_jwt', scope=scope)
                response = remote('/oauth/register', method='POST', json={'udap': '1', 'software_statement': assertion})
            elif action == 'token':
                d.require(PROVIDER == 'local' or not body.get('direct'), 'certificate-only authentication is unavailable in PF mode')
                subject = 'unregistered' if body.get('direct') else public['client_id']
                d.require(bool(subject), 'register first')
                assertion = d.statement(private, cert, subject, PUBLIC+TOKEN_PATH)
                response = remote(TOKEN_PATH, method='POST', data=dict(udap='1', grant_type='client_credentials',
                    client_assertion_type=d.ASSERTION_TYPE, client_assertion=assertion, scope=scope))
                handle = secrets.token_hex(12)
                local['tokens'][handle] = vault().encrypt(response.pop('access_token').encode()).decode()
                response['token_handle'] = handle
            elif action in ('documents', 'recommendations', 'reveal'):
                encrypted = local['tokens'].get(body.get('token_handle'))
                d.require(bool(encrypted), 'unknown token handle')
                bearer = vault().decrypt(encrypted.encode()).decode()
                if action == 'reveal':
                    return {'access_token': bearer}
                with httpx.Client(verify='/trust/ca.pem', timeout=15, trust_env=False) as client:
                    r = client.request('GET' if action == 'documents' else 'POST',
                        'https://resource:8000/'+action, headers={'Authorization': 'Bearer '+bearer},
                        json={'text': body.get('text', 'Review document retention policy')})
                return JSONResponse(r.json(), status_code=r.status_code)
            else:
                raise HTTPException(404, 'unknown action')
            if using_next:
                remote('/api/agents/'+aid+'/complete-rotation', request, 'POST', json={
                    'assertion': d.statement(private, cert, public['uri'], PUBLIC+'/rotation')})
                local['key'] = local.pop('next_key')
            response['protocol'] = dict(endpoint=PUBLIC+('/oauth/register' if action=='register' else TOKEN_PATH), provider=PROVIDER,
                claims=jwt.decode(assertion, options={'verify_signature': False}),
                certificate_fingerprint=latest['fingerprint'], note='Signature and bearer values redacted')
            return response


if ROLE == 'resource':
    @app.api_route('/{operation}', methods=['GET', 'POST'])
    async def resource(operation: str, request: Request):
        d.require(operation in ('documents', 'recommendations'), 'unknown resource')
        required = d.READ if operation == 'documents' else d.RECOMMEND
        d.require(request.method == ('GET' if operation == 'documents' else 'POST'), 'method not allowed')
        bearer = request.headers.get('authorization', '').removeprefix('Bearer ')
        info = remote('/internal/introspect', method='POST', json={'token': bearer, 'required_scope': required})
        if not info['active']:
            raise HTTPException(401, info.get('reason', 'invalid token'))
        if required not in info['scopes']:
            raise HTTPException(403, 'insufficient_scope: '+required)
        if operation == 'documents':
            return {'documents': [dict(id='policy', title='Example retention policy', organisation=info['org'],
                                        text='Synthetic POC document. Retain approved records for seven years.')]}
        body = await request.json()
        d.string_field(body, 'text')
        with transaction() as state:
            record = dict(id=secrets.token_hex(8), org=info['org'], agent=info['agent'], text=body['text'])
            state['recommendations'].append(record)
        return record


if __name__ == '__main__':
    import uvicorn
    uvicorn.run(app, host='0.0.0.0', port=8000, ssl_keyfile=f'/transport/{ROLE}/key.pem',
                ssl_certfile=f'/transport/{ROLE}/cert.pem')
