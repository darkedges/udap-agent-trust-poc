"""Real TLS handshake regression for strict Python certificate verification."""
import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
import demo
from poc.bootstrap import ensure_transport, transport_ready


class TransportTests(unittest.TestCase):
    def test_migration_idempotency_and_strict_handshake(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            _, old = demo.authority()
            original = old.public_bytes(serialization.Encoding.PEM)
            (path/'ca.pem').write_bytes(original)
            self.assertFalse(transport_ready(path))
            ensure_transport(path)
            replacement = (path/'ca.pem').read_bytes()
            self.assertNotEqual(original, replacement)
            self.assertTrue(transport_ready(path))
            ensure_transport(path)
            self.assertEqual(replacement, (path/'ca.pem').read_bytes())
            for host in ('authority', 'agent', 'resource', 'gateway'):
                for hostname in (host, 'localhost'):
                    with self.subTest(host=host, hostname=hostname):
                        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                        server.load_cert_chain(path/host/'cert.pem', path/host/'key.pem')
                        client = ssl.create_default_context(cafile=str(path/'ca.pem'))
                        client.verify_flags |= ssl.VERIFY_X509_STRICT
                        with socket.socket() as listener:
                            listener.bind(('127.0.0.1', 0))
                            listener.listen()
                            listener.settimeout(5)
                            errors = []
                            def serve():
                                try:
                                    raw, _ = listener.accept()
                                    raw.settimeout(5)
                                    with server.wrap_socket(raw, server_side=True) as tls:
                                        tls.sendall(b'OK')
                                except Exception as exc:
                                    errors.append(exc)
                            thread = threading.Thread(target=serve, daemon=True)
                            thread.start()
                            try:
                                with socket.create_connection(listener.getsockname(), timeout=5) as raw:
                                    with client.wrap_socket(raw, server_hostname=hostname) as tls:
                                        self.assertEqual(b'OK', tls.recv(2))
                            finally:
                                thread.join(timeout=6)
                            self.assertFalse(thread.is_alive())
                            self.assertEqual([], errors)


if __name__ == '__main__':
    unittest.main()
