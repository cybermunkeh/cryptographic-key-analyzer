import base64
import json
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, x25519
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def number(n):
    return b64(n.to_bytes((n.bit_length() + 7) // 8, 'big'))


def make_samples():
    key = rsa.generate_private_key(65537, 2048)
    pub = key.public_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'SYNTHETIC TEST ONLY')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(pub).serial_number(123)
            .not_valid_before(now-timedelta(days=2)).not_valid_after(now-timedelta(days=1))
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, None, None), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .sign(key, hashes.SHA256()))
    nums = key.private_numbers()
    jwk = {'kty': 'RSA', **{k: number(v) for k, v in {
        'n': nums.public_numbers.n, 'e': nums.public_numbers.e,
        'd': nums.d, 'p': nums.p, 'q': nums.q, 'dp': nums.dmp1,
        'dq': nums.dmq1, 'qi': nums.iqmp}.items()}}
    result = {
        'rsa-pkcs8.pem': (key.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption()), None),
        'rsa-pkcs1.pem': (key.private_bytes(S.Encoding.PEM, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption()), None),
        'rsa-pkcs8.der': (key.private_bytes(S.Encoding.DER, S.PrivateFormat.PKCS8, S.NoEncryption()), None),
        'rsa-pkcs1.der': (key.private_bytes(S.Encoding.DER, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption()), None),
        'rsa-public.pem': (pub.public_bytes(S.Encoding.PEM, S.PublicFormat.SubjectPublicKeyInfo), None),
        'rsa-public-pkcs1.pem': (pub.public_bytes(S.Encoding.PEM, S.PublicFormat.PKCS1), None),
        'rsa-public.der': (pub.public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo), None),
        'encrypted.pem': (key.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.BestAvailableEncryption(b'test-only')), 'test-only'),
        'encrypted.der': (key.private_bytes(S.Encoding.DER, S.PrivateFormat.PKCS8, S.BestAvailableEncryption(b'test-only')), 'test-only'),
        'rsa.ssh': (key.private_bytes(S.Encoding.PEM, S.PrivateFormat.OpenSSH, S.NoEncryption()), None),
        'encrypted.ssh': (key.private_bytes(S.Encoding.PEM, S.PrivateFormat.OpenSSH, S.BestAvailableEncryption(b'test-only')), 'test-only'),
        'rsa.pub': (pub.public_bytes(S.Encoding.OpenSSH, S.PublicFormat.OpenSSH), None),
        'certificate.pem': (cert.public_bytes(S.Encoding.PEM), None),
        'certificate.der': (cert.public_bytes(S.Encoding.DER), None),
        'bundle.pfx': (pkcs12.serialize_key_and_certificates(b'test', key, cert, None, S.BestAvailableEncryption(b'test-only')), 'test-only'),
        'unencrypted.p12': (pkcs12.serialize_key_and_certificates(b'test', key, cert, None, S.NoEncryption()), None),
        'rsa.jwk': (json.dumps(jwk).encode(), None),
        'oct.jwk': (json.dumps({'kty':'oct','k':b64(bytes(range(32)))}).encode(), None),
        'material.hex': (bytes(range(32)).hex().encode(), None),
        'material.base64': (base64.b64encode(bytes(range(32))), None),
        'material.bin': (bytes(range(32)), None),
        'wireguard.conf': (b'[Interface]\nPrivateKey = '+base64.b64encode(bytes(range(32)))+b'\n[Peer]\nPublicKey = '+base64.b64encode(bytes(range(32,64)))+b'\n', None),
        'openvpn.ovpn': (b'client\n<key>\n'+key.private_bytes(S.Encoding.PEM,S.PrivateFormat.PKCS8,S.NoEncryption())+b'</key>\n<cert>\n'+cert.public_bytes(S.Encoding.PEM)+b'</cert>\n',None),
    }
    for label, k in [('ecc',ec.generate_private_key(ec.SECP256R1())),('ed25519',ed25519.Ed25519PrivateKey.generate()),('x25519',x25519.X25519PrivateKey.generate())]:
        result[label+'.pem']=(k.private_bytes(S.Encoding.PEM,S.PrivateFormat.PKCS8,S.NoEncryption()),None)
        result[label+'-public.der']=(k.public_key().public_bytes(S.Encoding.DER,S.PublicFormat.SubjectPublicKeyInfo),None)
    import jks
    store=jks.KeyStore.new('jks',[
        jks.PrivateKeyEntry.new('synthetic-key',[cert.public_bytes(S.Encoding.DER)],result['rsa-pkcs8.der'][0]),
        jks.TrustedCertEntry.new('synthetic-cert',cert.public_bytes(S.Encoding.DER))])
    result['store.jks']=(store.saves('test-only'),'test-only')
    import pgpy
    from pgpy.constants import PubKeyAlgorithm, KeyFlags, HashAlgorithm, SymmetricKeyAlgorithm, CompressionAlgorithm
    pgp=pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign,1024)
    uid=pgpy.PGPUID.new('SYNTHETIC TEST ONLY')
    pgp.add_uid(uid,usage={KeyFlags.Sign},hashes=[HashAlgorithm.SHA256],ciphers=[SymmetricKeyAlgorithm.AES256],compression=[CompressionAlgorithm.ZLIB])
    result['openpgp.asc']=(str(pgp).encode(),None)
    result['openpgp-public.pgp']=(bytes(pgp.pubkey),None)
    pgp.protect('test-only',SymmetricKeyAlgorithm.AES256,HashAlgorithm.SHA256)
    result['openpgp-encrypted.asc']=(str(pgp).encode(),'test-only')
    return result
