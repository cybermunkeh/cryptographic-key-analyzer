import json
import math
import pytest
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519
from analyzer.core import import_data, statistics, audit, reference, raw_record, Record, PasswordRequired


FORMATS = ['rsa-pkcs8.pem','rsa-pkcs1.pem','rsa-pkcs8.der','rsa-pkcs1.der',
           'rsa-public.pem','rsa-public-pkcs1.pem','rsa-public.der','encrypted.pem',
           'encrypted.der','rsa.ssh','encrypted.ssh','rsa.pub','certificate.pem',
           'certificate.der','bundle.pfx','unencrypted.p12','rsa.jwk','oct.jwk',
           'material.hex','material.base64','material.bin','wireguard.conf','openvpn.ovpn',
           'ecc.pem','ecc-public.der','ed25519.pem','ed25519-public.der','x25519.pem','x25519-public.der',
           'store.jks','openpgp.asc','openpgp-public.pgp','openpgp-encrypted.asc']


@pytest.mark.parametrize('name', FORMATS)
def test_import_formats(material,name):
    blob,pw=material[name]
    records=import_data(blob,'extension-deliberately-wrong.txt',pw)
    assert records and all(len(r.data)>0 for r in records)
    for r in records:
        assert r.properties.get('parameter_consistency',True)
        json.dumps(r.report(), allow_nan=False)
    if name.startswith('certificate'):
        assert any('Expired' in msg for _,msg in records[0].findings)
        assert 'KeyUsage' in records[0].properties
        assert 'ExtendedKeyUsage' in records[0].properties


@pytest.mark.parametrize('name',['encrypted.pem','encrypted.der','encrypted.ssh','bundle.pfx'])
def test_password_needed_and_wrong(material,name):
    blob,_=material[name]
    with pytest.raises(PasswordRequired): import_data(blob)
    with pytest.raises(ValueError): import_data(blob,password='wrong')


def test_no_secrets_in_export(material):
    r=import_data(material['rsa-pkcs8.pem'][0])[0]
    report=json.dumps(r.report())
    assert 'parameters' not in r.report()
    assert bytes(r.parameters['d']).hex() not in report
    assert bytes(r.data).hex() not in report
    buf=r.data; private=r.parameters['d']; r.wipe()
    assert not any(buf) and not any(private) and not r.parameters


def test_entropy_known():
    uniform=statistics(bytes(range(256))*8)
    assert uniform['shannon_bits_per_byte']==8
    assert uniform['empirical_min_entropy']==8
    assert uniform['bit_balance']==.5
    assert uniform['chi_square']==0
    assert uniform['chi_square_p']==1
    constant=statistics(b'\0'*32)
    assert constant['shannon_bits_per_byte']==0
    assert constant['runs']==1
    assert constant['runs_z'] is None
    assert constant['chi_square_p'] is None
    assert 'INCONCLUSIVE' in constant['confidence']


def test_gcd_audit():
    p=rsa.generate_private_key(65537,1024).private_numbers().p
    q=rsa.generate_private_key(65537,1024).private_numbers().q
    s=rsa.generate_private_key(65537,1024).private_numbers().q
    a=Record('a','RSA',bytearray(b'a'),modulus=p*q)
    b=Record('b','RSA',bytearray(b'b'),modulus=p*s)
    assert any(sev=='CRITICAL' and 'Shared RSA prime' in msg for sev,_,msg in audit([a,b]))
    assert any('Identical RSA modulus' in msg for _,_,msg in audit([a,a]))


def test_duplicate_across_formats(material):
    a=import_data(material['rsa-pkcs8.pem'][0])[0]
    b=import_data(material['rsa.jwk'][0])[0]
    assert a.public_id==b.public_id
    assert any('Identical material' in msg for _,_,msg in audit([a,b]))


def test_invalid_rsa_jwk_rejected(material):
    obj=json.loads(material['rsa.jwk'][0]); obj['p']=obj['q']
    with pytest.raises(ValueError): import_data(json.dumps(obj).encode())


def test_invalid_ecc_point():
    from sample_factory import b64
    with pytest.raises(ValueError):
        import_data(json.dumps({'kty':'EC','crv':'P-256','x':b64(b'\0'*32),'y':b64(b'\0'*32)}).encode())


def test_low_order_x25519():
    key=x25519.X25519PublicKey.from_public_bytes(b'\0'*32)
    r=import_data(key.public_bytes(S.Encoding.DER,S.PublicFormat.SubjectPublicKeyInfo))[0]
    assert any('low-order' in msg for _,msg in r.findings)


@pytest.mark.parametrize('kind',['OS CSPRNG','Mersenne Twister (TEST)','Counter (TEST)','Pattern (TEST)','Biased (TEST)','Small seed (TEST)','LFSR (TEST)'])
def test_generators(kind):
    r=reference(kind,256,7,.25,16)
    assert len(r.data)==256 and r.data[:16]==b'\0'*16
    if kind!='OS CSPRNG': assert r.data==reference(kind,256,7,.25,16).data


def test_biased_endpoints():
    assert reference('Biased (TEST)',32,bias=0).data==b'\0'*32
    assert reference('Biased (TEST)',32,bias=1).data==b'\xff'*32


@pytest.mark.parametrize('blob',[b'',b'-----BEGIN PRIVATE KEY-----\ncorrupt\n-----END PRIVATE KEY-----',b'{"kty":"invalid"}'])
def test_malformed(blob):
    with pytest.raises(ValueError): import_data(blob)


def test_ambiguous_raw():
    data=b'0'+bytes(range(31))
    assert import_data(data)[0].data==data
    assert import_data(b'deadbeef',force_raw=True)[0].data==b'deadbeef'


def test_invalid_wireguard_length():
    with pytest.raises(ValueError): import_data(b'[Interface]\nPrivateKey = AA==\n')


def test_jks_password_and_pgp_password(material):
    for name in ['store.jks','openpgp-encrypted.asc']:
        with pytest.raises(PasswordRequired): import_data(material[name][0])
        with pytest.raises(Exception): import_data(material[name][0],password='wrong')


def test_optional_unsupported_explicit():
    with pytest.raises(ValueError): import_data(b'PuTTY-User-Key-File-3: ssh-rsa\n')
    refs=import_data(b'client\nkey file.pem\ncert file.crt')
    assert len(refs)==2 and all(r.properties['status']=='pending_reference' for r in refs)
