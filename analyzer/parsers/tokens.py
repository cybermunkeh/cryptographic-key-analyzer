import base64
import json
import re
from urllib.parse import urlparse,parse_qs
from ..core import decode64
from .standard import text

def otp(data,c):
    uri=urlparse(text(data)); query=parse_qs(uri.query)
    if uri.scheme!='otpauth' or uri.netloc not in ('totp','hotp'):
        return [c.status('OTP','Unsupported OTP URI encoding')]
    value=query['secret'][0].replace(' ','').upper()
    raw=base64.b32decode(value+'='*((-len(value))%8),casefold=True)
    algorithm=query.get('algorithm',['SHA1'])[0].upper()
    if algorithm not in ('SHA1','SHA256','SHA512'): raise ValueError('Unsupported OTP hash')
    digits=int(query.get('digits',['6'])[0]); period=int(query.get('period',['30'])[0])
    if digits not in (6,7,8) or period<=0: raise ValueError('Invalid OTP parameters')
    if uri.netloc=='hotp' and int(query['counter'][0])<0: raise ValueError('Invalid HOTP counter')
    r=c.material(raw,'TOTP / HOTP secret','seed','HMAC-'+algorithm)
    r.properties.update(otp_type=uri.netloc,digits=digits,period=period,validation='Encoding and parameter validation; no account or server verification')
    if len(raw)<16: r.findings.append(('MEDIUM','OTP secret shorter than 128 bits'))
    return [r]

def jwt(data,c):
    parts=text(data).split('.')
    header=json.loads(decode64(parts[0])); algorithm=header.get('alg')
    if not isinstance(header,dict) or not isinstance(algorithm,str): raise ValueError('Invalid JWT header')
    meta=c.status('JWT / JWE','Token signatures and claims are unverified; token data is not key material','unverified','other_secret')
    # Do not export arbitrary header values or claims: they can contain credentials.
    known={'none','HS256','HS384','HS512','RS256','RS384','RS512','PS256','PS384','PS512','ES256','ES384','ES512','EdDSA','RSA-OAEP','RSA-OAEP-256','dir','ECDH-ES','A128KW','A256KW'}
    meta.properties['declared_algorithm']=algorithm if algorithm in known else 'unknown / unsupported'
    result=[meta]
    if len(parts)==5:
        meta.properties['status']='encrypted'
        for i,label in enumerate(['encrypted_key','iv','ciphertext','tag'],1):
            if parts[i]: result.append(c.material(decode64(parts[i]),'JWE '+label,'signature' if label=='tag' else 'other_secret',label=label,status='encrypted'))
        return result
    payload=decode64(parts[1]); signature=decode64(parts[2]) if parts[2] else b''
    if algorithm=='none': meta.findings.append(('HIGH','Unsigned JWT (alg=none)'))
    elif not signature: meta.findings.append(('HIGH','JWT signature is missing'))
    if signature:
        r=c.material(signature,'JWT signature','signature',label='signature'); r.properties['signature_verification']='NOT PERFORMED'
        expected={'HS256':32,'HS384':48,'HS512':64,'ES256':64,'ES384':96,'ES512':132}
        if algorithm in expected and len(signature)!=expected[algorithm]: r.findings.append(('HIGH','JWT signature length inconsistent with declared algorithm'))
        result.append(r)
    # Entire payload is retained masked for inspection, never in the report metadata.
    result.append(c.material(payload,'JWT payload (unverified)','other_secret',label='payload',status='unverified'))
    if isinstance(header.get('jwk'),dict): result.extend(c.child(json.dumps(header['jwk']).encode(),'header.jwk'))
    try:
        claims=json.loads(payload)
        if isinstance(claims,dict):
            from .structured import walk
            result.extend(walk(claims,c,'claims'))
    except ValueError: pass
    return result

def token_detect(data):
    t=text(data)
    if not re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]*',t) or len(t.split('.')) not in (3,5): return False
    try: header=json.loads(decode64(t.split('.')[0]))
    except Exception: return False
    return isinstance(header,dict) and 'alg' in header

def register(registry):
    registry.register('OTP URI',lambda d:text(d).startswith(('otpauth://','otpauth-migration://')),otp,110)
    registry.register('JWT / JWE',token_detect,jwt,95)
