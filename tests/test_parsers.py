import base64
import hashlib
import hmac
import json
import struct
from pathlib import Path
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa,ec,ed25519,x25519
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.primitives.serialization import pkcs7
from analyzer.core import import_data,PasswordRequired
from analyzer.parsers import get_registry
from analyzer.parsers.registry import Registry
from analyzer.references import resolve_references
from sample_factory import b64
from parser_fixtures import make_blob,ppk_fixture

def test_registry_extension_without_core_changes():
    reg=Registry()
    reg.register('Custom format',lambda d:d.startswith(b'CUSTOM:'),lambda d,c:[c.material(d[7:],'Custom','seed')])
    r=reg.parse(b'CUSTOM:abcdef')[0]
    assert r.data==b'abcdef' and r.properties['role']=='seed'
    assert len(get_registry().parsers)>=12

@pytest.mark.parametrize('fmt',['json','yaml','toml','ini','env'])
def test_structured_containers(fmt,material):
    pem=material['rsa-pkcs8.pem'][0].decode()
    if fmt=='json': blob=json.dumps({'nested':{'private_key':pem},'sha256':'aa'*32}).encode()
    elif fmt=='yaml': blob=yaml.safe_dump({'nested':{'private_key':pem},'sha256':'aa'*32}).encode()
    elif fmt=='toml': blob=('[nested]\nprivate_key = """'+pem+'"""\nsha256 = "'+'aa'*32+'"\n').encode()
    elif fmt=='ini': blob=('[nested]\nprivate_key = '+pem.replace('\n','\n ')+'\nsha256 = '+'aa'*32+'\n').encode()
    else: blob=('export PRIVATE_KEY='+json.dumps(pem)+'\nSHA256='+'aa'*32+'\n').encode()
    records=import_data(blob,'misleading.bin')
    assert any(r.properties.get('algorithm')=='RSA' and r.properties['role']=='private_key' for r in records)
    assert any(r.properties['role']=='hash' and r.data==b'\xaa'*32 for r in records)
    exported=json.dumps([r.report() for r in records])
    assert pem not in exported and 'aa'*32 not in exported

def test_kubernetes_no_double_decode(material):
    obj={'apiVersion':'v1','kind':'Secret','data':{'tls.key':base64.b64encode(material['rsa-pkcs8.pem'][0]).decode(),'password':base64.b64encode(b'password').decode()},'stringData':{'token':'deadbeef'}}
    records=import_data(yaml.safe_dump(obj).encode())
    assert any(r.properties['role']=='private_key' for r in records)
    assert any(r.data==b'password' for r in records)
    assert any(r.data==b'deadbeef' for r in records)
    assert all(r.properties['container']=='Kubernetes Secret' for r in records)

def test_tailscale_state():
    profile=base64.b64encode(json.dumps({'PrivateNodeKey':'privkey:'+bytes(range(32)).hex()}).encode()).decode()
    state={'_machinekey':base64.b64encode(('privkey:'+bytes(range(32,64)).hex()).encode()).decode(),'profile-123':profile}
    records=import_data(json.dumps(state).encode())
    assert len(records)==2
    assert all(r.properties['algorithm']=='X25519' and r.properties['role']=='private_key' for r in records)

def test_wireguard_all_roles():
    raw=base64.b64encode(bytes(range(32))).decode()
    records=import_data(f'[Interface]\nPrivateKey = {raw}\n[Peer]\nPublicKey={raw}\nPresharedKey={raw}\n'.encode())
    assert [r.properties['role'] for r in records]==['private_key','public_key','symmetric_key']
    assert all(len(r.data)>0 for r in records)

def test_openvpn_embedded_and_refs(material):
    static=b'# synthetic\n-----BEGIN OpenVPN Static key V1-----\n'+bytes(range(256)).hex().encode()+b'\n-----END OpenVPN Static key V1-----'
    blob=b'client\n<key>\n'+material['rsa-pkcs8.pem'][0]+b'</key>\n<tls-auth>\n'+static+b'\n</tls-auth>\n<tls-crypt>\n'+static+b'\n</tls-crypt>\ncert "external cert.pem"\nkey "C:\\keys\\external.pem"\n'
    records=import_data(blob)
    assert len(records)==5
    assert sum(r.properties['role']=='symmetric_key' for r in records)==2
    assert all(len(r.parameters)==4 for r in records if r.properties['role']=='symmetric_key')
    refs=[r.references[0]['path'] for r in records if r.references]
    assert refs==['external cert.pem','C:\\keys\\external.pem']
    assert import_data(static)[0].data==bytes(range(256))

def test_ipsec():
    records=import_data(b': PSK "test secret"\n: RSA key.pem "unlock"\ninclude /etc/ipsec.d/*.secrets\n')
    assert any(r.data==b'test secret' and r.properties['role']=='symmetric_key' for r in records)
    assert sum(bool(r.references) for r in records)==2
    assert any(r.data==b'unlock' for r in records)

@pytest.mark.parametrize('blob',[b'secrets { ike-1 { secret = 0x00112233 } }',b'secrets {\n ike-1 {\n secret = 0x00112233\n }\n}\n'])
def test_strongswan_block_secret(blob):
    records=import_data(blob)
    assert any(r.data==b'\0\x11\x22\x33' and r.properties['role']=='symmetric_key' for r in records)

def test_zerotier_components():
    a=x25519.X25519PrivateKey.generate(); b=ed25519.Ed25519PrivateKey.generate()
    raw=lambda k:k.private_bytes(S.Encoding.Raw,S.PrivateFormat.Raw,S.NoEncryption())
    pub=lambda k:k.public_key().public_bytes(S.Encoding.Raw,S.PublicFormat.Raw)
    identity='0123456789:0:'+(pub(a)+pub(b)).hex()+':'+(raw(a)+raw(b)).hex()
    records=import_data(identity.encode())
    assert len(records)==2 and all(r.properties['identity_component_consistency'] for r in records)
    assert {r.properties['algorithm'] for r in records}=={'Ed25519','X25519'}
    bad=identity[:-2]+'00'; records=import_data(bad.encode())
    assert any(not r.properties['identity_component_consistency'] for r in records)

def test_csr_and_pkcs7(material):
    key=S.load_pem_private_key(material['rsa-pkcs8.pem'][0],None)
    csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key,hashes.SHA256())
    for encoding in (S.Encoding.PEM,S.Encoding.DER):
        r=import_data(csr.public_bytes(encoding))[0]
        assert r.properties['role']=='certificate_request' and r.properties['signature_valid']
    cert=x509.load_pem_x509_certificate(material['certificate.pem'][0])
    builder=pkcs7.PKCS7SignatureBuilder().set_data(b'synthetic payload').add_signer(cert,key,hashes.SHA256())
    for encoding in (S.Encoding.PEM,S.Encoding.DER):
        records=import_data(builder.sign(encoding,[]))
        assert {r.properties['role'] for r in records}=={'certificate','signature'}
        assert next(r for r in records if r.properties['role']=='signature').properties['signature_verification']=='NOT PERFORMED'

def test_jwt_roles_no_claim_export():
    token=b64(b'{"alg":"HS256"}')+'.'+b64(b'{"sub":"private-user","secret":"do-not-export"}')+'.'+b64(b'\x11'*32)
    records=import_data(token.encode())
    assert any(r.properties['role']=='signature' for r in records)
    assert any(r.format.startswith('JWT payload') for r in records)
    report=json.dumps([r.report() for r in records])
    assert 'private-user' not in report and 'do-not-export' not in report
    assert all(not r.properties.get('signature_valid') for r in records)

@pytest.mark.parametrize('mode',['totp','hotp'])
def test_otp(mode):
    token=f'otpauth://{mode}/Test?secret=JBSWY3DPEHPK3PXP&counter=0'
    r=import_data(token.encode())[0]
    assert r.properties['role']=='seed' and r.data==base64.b32decode('JBSWY3DPEHPK3PXP')

def test_pvk_and_snk(material):
    key=S.load_pem_private_key(material['rsa-pkcs8.pem'][0],None); blob=make_blob(key)
    pvk=struct.pack('<6I',0xb0b5f11e,0,2,0,0,len(blob))+blob
    snk_public=make_blob(key,False); strongname=struct.pack('<III',0x2400,0x8004,len(snk_public))+snk_public
    for data in (blob,pvk,snk_public,strongname):
        r=import_data(data)[0]
        assert r.modulus==key.public_key().public_numbers().n and r.properties.get('parameter_consistency',True)
    encrypted=bytearray(pvk); encrypted[12:16]=struct.pack('<I',1)
    assert import_data(bytes(encrypted))[0].properties['status']=='encrypted'
    with pytest.raises(ValueError): import_data(blob[:-1])

@pytest.mark.parametrize('version',[2,3])
@pytest.mark.parametrize('encrypted',[False,True])
@pytest.mark.parametrize('kind',['RSA','ECC','Ed25519'])
def test_ppk(version,encrypted,kind,material):
    key=S.load_pem_private_key(material[{'RSA':'rsa-pkcs8.pem','ECC':'ecc.pem','Ed25519':'ed25519.pem'}[kind]][0],None)
    blob=ppk_fixture(key,version,b'test-only' if encrypted else None)
    if encrypted:
        with pytest.raises(PasswordRequired): import_data(blob)
        with pytest.raises(ValueError): import_data(blob,password='wrong')
    r=import_data(blob,password='test-only' if encrypted else None)[0]
    assert r.properties['mac_valid'] and r.properties['algorithm']==kind and r.properties['role']=='private_key'
    with pytest.raises(ValueError): import_data(blob.replace(b'SYNTHETIC ONLY',b'MODIFIED ONLY'),password='test-only' if encrypted else None)

def test_reference_no_access_without_approval(tmp_path,monkeypatch):
    records=import_data(b'client\nkey referenced.pem\n')
    records[0].source_path=str(tmp_path/'config.ovpn')
    loaded=[]; approved=[]
    def no_read(*args,**kwargs): pytest.fail('A denied reference was accessed')
    with monkeypatch.context() as m:
        m.setattr(Path,'read_bytes',no_read); m.setattr(Path,'stat',no_read)
        assert resolve_references(records,lambda *a:False,loaded.append)==['denied']
    assert not loaded
    result=resolve_references(records,lambda path,purpose:approved.append(path) or True,loaded.append)
    assert result==['loaded'] and loaded==[[str(tmp_path/'referenced.pem')]]

def test_references_not_automatically_read(tmp_path,monkeypatch):
    monkeypatch.setattr(Path,'read_bytes',lambda *a:pytest.fail('Parser read an external file'))
    records=import_data(b'client\nkey nonexistent.pem\ncert another.pem\n')
    assert len(records)==2 and all(r.references for r in records)

def test_hostile_yaml_and_unknown_envelopes():
    for blob in (b'secret: !!python/object/apply:os.system [echo BAD]',b'a: &a [*a]\nsecret: *a'):
        records=import_data(blob)
        assert records[0].properties['status']=='invalid'
    r=import_data(b'-----BEGIN PROPRIETARY SECRET-----\nYWJjZA==\n-----END PROPRIETARY SECRET-----')[0]
    assert r.properties['status']=='unsupported' and not r.data

def test_authorized_keys_known_hosts(material):
    public=material['rsa.pub'][0]
    blob=b'# comment\ncommand="echo test",no-pty '+public+b' user\n|1|hash|hash '+public+b'\n'
    records=import_data(blob)
    assert len(records)==2 and all(r.properties['role']=='public_key' for r in records)


def test_encoded_der_and_json_ssh_siblings(material):
    records=import_data(base64.b64encode(material['rsa-pkcs8.der'][0]))
    assert records[0].properties['algorithm']=='RSA'
    obj={'ssh_key':material['rsa.pub'][0].decode(),'sha256':'aa'*32}
    records=import_data(yaml.safe_dump(obj).encode())
    assert {r.properties['role'] for r in records}=={'public_key','hash'}


def test_openpgp_ecc_extraction():
    import pgpy
    from pgpy.constants import PubKeyAlgorithm,EllipticCurveOID
    key=pgpy.PGPKey.new(PubKeyAlgorithm.ECDSA,EllipticCurveOID.NIST_P256)
    r=import_data(bytes(key))[0]
    assert r.properties['algorithm']=='ECC' and r.properties['parameter_consistency']
