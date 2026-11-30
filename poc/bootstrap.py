"""Create persistent, separate transport and agent-issuance CAs."""
from pathlib import Path
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
import demo as d

def save(path, key, cert):
    path.mkdir(parents=True, exist_ok=True)
    (path/'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (path/'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))

def issuing_authority():
    key = d.keypair()
    dn = d.name('POC Agent Issuing CA')
    cert = (x509.CertificateBuilder().subject_name(dn).issuer_name(dn)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc)-timedelta(minutes=1))
            .not_valid_after(datetime.now(timezone.utc)+timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .sign(key, hashes.SHA256()))
    return key, cert

def transport_ready(transport):
    try:
        root = x509.load_pem_x509_certificate((transport/'ca.pem').read_bytes())
        root.extensions.get_extension_for_class(x509.KeyUsage)
        root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        for host in ('gateway', 'authority', 'agent', 'resource'):
            leaf = x509.load_pem_x509_certificate((transport/host/'cert.pem').read_bytes())
            leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
            leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
            if not (transport/host/'key.pem').exists() or leaf.not_valid_after_utc <= datetime.now(timezone.utc):
                return False
        return root.not_valid_after_utc > datetime.now(timezone.utc)
    except (OSError, ValueError, x509.ExtensionNotFound):
        return False


def ensure_transport(transport):
    if not transport_ready(transport):
        print('Generating strict-verification-compatible transport CA and certificates. Trust the exported CA again.', flush=True)
        key, root = d.authority()
        # Transport CA and leaf last one year to avoid daily trust setup.
        dn = root.subject
        root = (x509.CertificateBuilder().subject_name(dn).issuer_name(dn)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(datetime.now(timezone.utc)-timedelta(minutes=1))
                .not_valid_after(datetime.now(timezone.utc)+timedelta(days=365))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                    key_encipherment=False, data_encipherment=False, key_agreement=False,
                    key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
                .sign(key, hashes.SHA256()))
        transport.mkdir(parents=True, exist_ok=True)
        (transport/'ca.pem').write_bytes(root.public_bytes(serialization.Encoding.PEM))
        for host in ('gateway', 'authority', 'agent', 'resource'):
            leaf_key = d.keypair()
            leaf = (x509.CertificateBuilder().subject_name(d.name(host)).issuer_name(root.subject)
                    .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(datetime.now(timezone.utc)-timedelta(minutes=1))
                    .not_valid_after(datetime.now(timezone.utc)+timedelta(days=365))
                    .add_extension(x509.SubjectAlternativeName([
                        x509.DNSName(host), x509.DNSName('localhost')]), False)
                    .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                    .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                        key_encipherment=True, data_encipherment=False, key_agreement=False,
                        key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), True)
                    .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), False)
                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                    .sign(key, hashes.SHA256()))
            save(transport/host, leaf_key, leaf)


def main():
    transport = Path('/transport')
    ensure_transport(transport)
    if not Path('/issuer/cert.pem').exists():
        key, root = issuing_authority()
        save(Path('/issuer'), key, root)
    Path('/trust').mkdir(parents=True, exist_ok=True)
    Path('/trust/ca.pem').write_bytes((transport/'ca.pem').read_bytes())

if __name__ == '__main__':
    main()
