"""Microsoft CAPI RSA blobs (.snk) and unencrypted PVK envelopes."""
import struct
from cryptography.hazmat.primitives.asymmetric import rsa
from ..core import key_record

def capi(data,c):
    if len(data)>=32 and data[12] in (6,7) and data[20:24] in (b'RSA1',b'RSA2'):
        _,_,length=struct.unpack('<III',data[:12])
        if length!=len(data)-12: raise ValueError('Strong-name blob length mismatch')
        data=data[12:]
    if len(data)<20: raise ValueError('Truncated CAPI blob')
    typ,version,reserved,alg,magic,bits,e=struct.unpack('<BBHIIII',data[:20])
    if version!=2 or reserved or magic not in (0x31415352,0x32415352) or typ not in (6,7):
        return [c.status('Microsoft CAPI','Unsupported CAPI blob type or algorithm')]
    if bits<512 or bits>16384 or bits%16: raise ValueError('Unsupported RSA bit length')
    nbytes=bits//8; pos=20
    def take(size):
        nonlocal pos
        if pos+size>len(data): raise ValueError('Truncated RSA blob')
        n=int.from_bytes(data[pos:pos+size],'little'); pos+=size; return n
    n=take(nbytes); pub=rsa.RSAPublicNumbers(e,n)
    if typ==7 and magic==0x32415352:
        p,q,dp,dq,iq,d=[take(s) for s in [nbytes//2]*5+[nbytes]]
        key=rsa.RSAPrivateNumbers(p,q,d,dp,dq,iq,pub).private_key()
    elif typ==6 and magic==0x31415352: key=pub.public_key()
    else: raise ValueError('Inconsistent RSA blob type')
    if pos!=len(data): raise ValueError('Unexpected trailing CAPI bytes')
    r=key_record(key,c.name,'Microsoft CAPI / .NET SNK'); r.properties['capi_algorithm_id']=alg
    return [r]

def parse(data,c):
    if data[:4]==b'\x1e\xf1\xb5\xb0':
        if len(data)<24: raise ValueError('Truncated PVK')
        _,reserved,keytype,encrypted,saltlen,keylen=struct.unpack('<6I',data[:24])
        if reserved or 24+saltlen+keylen!=len(data): raise ValueError('Invalid PVK length')
        if encrypted:
            return [c.status('Microsoft PVK','Encrypted PVK recognized; local PVK decryption is not implemented','encrypted','private_key')]
        result=capi(data[24+saltlen:],c)
        for r in result: r.format='Microsoft PVK'; r.properties['pvk_keytype']=keytype
        return result
    return capi(data,c)

def register(registry):
    registry.register('Microsoft PVK / SNK',lambda d:d[:4]==b'\x1e\xf1\xb5\xb0' or (len(d)>=20 and d[0] in (6,7) and d[8:12] in (b'RSA1',b'RSA2')) or (len(d)>=32 and d[12] in (6,7) and d[20:24] in (b'RSA1',b'RSA2')),parse,110)
