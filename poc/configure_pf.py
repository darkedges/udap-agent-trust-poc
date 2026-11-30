"""Configure only the isolated POC PF instance over explicitly trusted TLS."""
import os
import secrets
from pathlib import Path
from poc.pingfederate import PingFederate, ATM, secret


def configure():
    pf = PingFederate()
    public = os.getenv('PUBLIC_URL', 'https://localhost:8443')
    settings = pf.checked(pf.call('/serverSettings', admin=True))
    settings['federationInfo']['baseUrl'] = public
    pf.checked(pf.call('/serverSettings', admin=True, method='PUT', json=settings))
    oauth = pf.checked(pf.call('/oauth/serverSettings', admin=True))
    oauth['tokenEndpointBaseUrl'] = public
    # Preserve other OAuth settings; register our two static scopes.
    scopes = oauth.setdefault('scopes', {}).setdefault('commonScopes', [])
    for name in ('documents.read', 'recommendations.create'):
        if not any(s.get('name') == name for s in scopes):
            scopes.append({'name': name, 'description': 'UDAP POC '+name})
    pf.checked(pf.call('/oauth/serverSettings', admin=True, method='PUT', json=oauth))

    def upsert(collection, identifier, payload):
        current = pf.call(collection+'/'+identifier, admin=True)
        if current.status_code != 404:
            pf.checked(current)
        response = pf.call(collection if current.status_code == 404 else collection+'/'+identifier,
                           admin=True, method='POST' if current.status_code == 404 else 'PUT', json=payload)
        pf.checked(response)

    upsert('/oauth/accessTokenManagers', ATM, dict(id=ATM, name='UDAP reference tokens',
        pluginDescriptorRef={'id':'org.sourceid.oauth20.token.plugin.impl.ReferenceBearerAccessTokenManagementPlugin'},
        configuration={'fields':[{'name':'Token Length','value':'56'}, {'name':'Token Lifetime','value':'1'}]},
        attributeContract={'extendedAttributes':[{'name':'iss'}, {'name':'aud'}]},
        accessControlSettings={'restrictClients':False}))
    upsert('/oauth/accessTokenMappings', 'client_credentials%7C'+ATM, dict(
        context={'type':'CLIENT_CREDENTIALS'}, accessTokenManagerRef={'id':ATM},
        attributeContractFulfillment={
            'iss':{'source':{'type':'TEXT'},'value':public},
            'aud':{'source':{'type':'TEXT'},'value':'urn:udap-poc:resources'}}))
    upsert('/oauth/clients', 'udap-resource', dict(clientId='udap-resource', name='UDAP resource introspection',
        enabled=True, clientAuth={'type':'SECRET','secret':secret('PF_INTROSPECTION_SECRET')},
        grantTypes=['ACCESS_TOKEN_VALIDATION'], defaultAccessTokenManagerRef={'id':ATM},
        restrictToDefaultAccessTokenManager=True))
    pf.ready()
    print('PF configuration applied. Run the capability test before accepting the integration.')


if __name__ == '__main__':
    configure()
