import base64
import json
import re
from cryptography import x509
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.serialization import pkcs7
from ..core import _legacy_import_data, key_record, is_der

PEM=re.compile(rb'-----BEGIN ([A-Za-z0-9 -]+)-----.*?-----END \1-----',re.S)
SSH=re.compile(r'(?<!\S)((?:ssh-|ecdsa-sha2-|sk-)[\w@.+-]+)\s+([A-Za-z0-9+/]+={0,2})(?=\s|$)')

def text(data):
    try: return data.decode('utf-8-sig').strip()
    except UnicodeError: return ''

def jwk(data,c):
    obj=json.loads(data)
    result=[]
    for i,entry in enumerate(obj.get('keys',[obj])):
        try:
            records=_legacy_import_data(json.dumps(entry).encode(),c.name+f':jwk[{i}]',c.password)
            for r in records:
                if entry['kty']=='oct': r.properties.update(role='symmetric_key',status='parsed',algorithm='JWK symmetric key (algorithm unspecified)')
                r.properties['container']='JWK / JWKS'
            result.extend(records)
        except Exception:
            result.append(c.status('JWK','Unsupported key type or invalid JWK parameters','invalid'))
    if len(result)==1 and result[0].properties['status']=='invalid': raise ValueError('Invalid JWK')
    return result

def jwk_detect(data):
    t=text(data)
    if not t.startswith('{'): return False
    try: obj=json.loads(t)
    except ValueError: return False
    return isinstance(obj,dict) and ('kty' in obj or isinstance(obj.get('keys'),list) and (not obj['keys'] or any(isinstance(v,dict) and 'kty' in v for v in obj['keys'])))

def standards(data,c):
    t=text(data)
    if t.startswith('-----BEGIN'):
        header=t.splitlines()[0]
        if not any(label in header for label in ('PRIVATE KEY','PUBLIC KEY','CERTIFICATE','PKCS7','CMS','PGP')):
            return [c.status('PEM envelope','Recognized PEM envelope; payload type is unsupported')]
    if 'CERTIFICATE REQUEST' in t or is_der(data):
        try: csr=(x509.load_pem_x509_csr if t.startswith('-----BEGIN') else x509.load_der_x509_csr)(data)
        except ValueError: pass
        else:
            r=key_record(csr.public_key(),c.name,'X.509 CSR')
            r.properties.update(role='certificate_request',subject=csr.subject.rfc4514_string(),signature_valid=csr.is_signature_valid,signature_algorithm=csr.signature_algorithm_oid.dotted_string)
            r.parameters['signature']=bytearray(csr.signature)
            if not csr.is_signature_valid: r.findings.append(('HIGH','CSR signature invalid'))
            return [r]
    if 'PKCS7' in t or 'CMS' in t or is_der(data):
        try: certs=(pkcs7.load_pem_pkcs7_certificates if t.startswith('-----BEGIN') else pkcs7.load_der_pkcs7_certificates)(data)
        except ValueError: pass
        else:
            result=[key_record(cert.public_key(),c.name+f':certificate[{i}]','PKCS#7 certificate',cert) for i,cert in enumerate(certs)]
            from asn1crypto import cms,pem
            der=pem.unarmor(data)[2] if pem.detect(data) else data
            content=cms.ContentInfo.load(der)['content']
            for i,signer in enumerate(content['signer_infos']):
                r=c.material(signer['signature'].native,'PKCS#7 signature','signature',label=f'signature[{i}]')
                r.properties.update(signature_verification='NOT PERFORMED',digest_algorithm=signer['digest_algorithm']['algorithm'].native)
                r.findings.append(('INCONCLUSIVE','CMS signature, signer trust and signed content are not verified'))
                result.append(r)
            return result or [c.status('PKCS#7','No certificates or signatures in bundle','no_material')]
    return _legacy_import_data(data,c.name,c.password)

def ssh_lines(data,c):
    result=[]
    for line_no,line in enumerate(text(data).splitlines(),1):
        if not line.strip() or line.lstrip().startswith('#'): continue
        match=SSH.search(line)
        if not match: continue
        try:
            key=S.load_ssh_public_key((' '.join(match.groups())).encode())
            result.append(key_record(key,c.name+f':line[{line_no}]','OpenSSH key list'))
        except (ValueError,Exception) as exc:
            # Do not place untrusted parser exceptions or comments into properties/logs.
            result.append(c.status('OpenSSH','Unsupported SSH key type or invalid SSH public key','unsupported'))
    return result

def embedded_pem(data,c):
    return [r for i,m in enumerate(PEM.finditer(data)) for r in c.child(m.group(),f'pem[{i}]')]

def encoded_material(data,c):
    result=_legacy_import_data(data,c.name,c.password)
    if len(result)==1 and result[0].format in ('HEX','Base64'):
        blob=bytes(result[0].data)
        if is_der(blob) or PEM.search(blob) or blob[:4] in (b'\x1e\xf1\xb5\xb0',b'\xfe\xed\xfe\xed') or len(blob)>12 and blob[8:12] in (b'RSA1',b'RSA2'):
            try: return c.child(blob,'decoded')
            finally: result[0].wipe()
    return result

def register(registry):
    registry.register('JWK',jwk_detect,jwk,109)
    registry.register('OpenSSH lists',lambda d:any(SSH.search(line) for line in text(d).splitlines() if not line.lstrip().startswith('#')),ssh_lines,86)
    registry.register('Standard keys',lambda d:(text(d).startswith('-----BEGIN') and len(list(PEM.finditer(d)))<=1) or is_der(d) or d[:4] in (b'\xfe\xed\xfe\xed',b'\xce\xce\xce\xce') or (bool(d) and d[0] in (0x94,0x95,0x96,0x98,0x99,0x9a,0xc5,0xc6)),standards,60)
    registry.register('Embedded PEM',lambda d:bool(PEM.search(d)),embedded_pem,30)
    registry.register('Encoded raw material',lambda d:bool(re.fullmatch(r'(?:0x)?[0-9a-fA-F\s]+',text(d))) or bool(re.fullmatch(r'[A-Za-z0-9+/\s]+={0,2}',text(d))),encoded_material,-100)
