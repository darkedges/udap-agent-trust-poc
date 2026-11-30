"""Full lifecycle across all ASGI services; network/TLS/Postgres need the Compose smoke run."""
import importlib.util
import os
import unittest
from contextlib import contextmanager
from unittest.mock import patch
from fastapi.testclient import TestClient
from cryptography.fernet import Fernet
import demo as d
from poc import smoke


class StackTests(unittest.TestCase):
    def test_full_lifecycle(self):
        services = {}
        rootkey, root = d.authority()
        for role in ('authority', 'agent', 'resource'):
            with patch.dict(os.environ, ROLE=role, SERVICE_SECRET='test-service'):
                spec = importlib.util.spec_from_file_location('poc_'+role, 'poc/app.py')
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
            state = module.initial()
            def storage(data):
                @contextmanager
                def transaction():
                    yield data
                return transaction
            module.transaction = storage(state)
            module.issuer = lambda: (rootkey, root)
            key = Fernet(Fernet.generate_key())
            module.vault = lambda key=key: key
            services[role] = module.app

        async def gateway(scope, receive, send):
            if scope['type'] == 'lifespan':
                return await services['authority'](scope, receive, send)
            path = scope['path']
            role = 'agent' if path.startswith('/agent/') else 'resource' if path in ('/documents','/recommendations') else 'authority'
            await services[role](scope, receive, send)

        def client(*args, **kwargs):
            return TestClient(gateway, base_url=kwargs.get('base_url', 'https://gateway'))

        with patch('httpx.Client', client):
            results = smoke.run()
        self.assertGreaterEqual(len(results), 20)


if __name__ == '__main__':
    unittest.main()
