"""PPK framing; cryptographic operations use hashlib/hmac, Argon2 and OpenSSL."""
import base64
import hashlib
import hmac
import struct
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa,ec,ed25519,dsa
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from ..core import key_record,PasswordRequired

def string(data): return struct.pack('>I',len(data))+data

class Reader:
    def __init__(self,data): self.data=data; self.pos=0
    def read(self):
        if self.pos+4>len(self.data): raise ValueError('Truncated SSH string')
        n=struct.unpack('>I',self.data[self.pos:self.pos+4])[0]; self.pos+=4
        if n>len(self.data)-self.pos: raise ValueError('Truncated SSH string')
        value=self.data[self.pos:self.pos+n]; self.pos+=n; return value
    def number(self):
        raw=self.read()
        if raw and raw[0]&128: raise ValueError('Negative SSH mpint')
        return int.from_bytes(raw,'big')

def parse(data,c):
    lines=data.decode('utf-8').splitlines(); first=lines.pop(0).split(': ',1)
    version=int(first[0].rsplit('-',1)[1]); algorithm=first[1].encode(); fields={}; blobs={}
    if version not in (2,3): return [c.status('PuTTY PPK','PPK version is not supported')]
    pos=0
    while pos<len(lines):
        k,v=lines[pos].split(': ',1); pos+=1
        if k.endswith('-Lines'):
            count=int(v)
            if not 0<count<=4096 or pos+count>len(lines): raise ValueError('Invalid PPK line count')
            blobs[k]=base64.b64decode(''.join(lines[pos:pos+count]),validate=True); pos+=count
        else:
            if k in fields: raise ValueError('Duplicate PPK header')
            fields[k]=v
    public=blobs['Public-Lines']; private=blobs['Private-Lines']; enc=fields['Encryption'].encode(); pw=c.password or b''
    if enc not in (b'none',b'aes256-cbc'): return [c.status('PuTTY PPK','Unsupported PPK encryption','encrypted','private_key')]
    if enc!=b'none' and c.password is None: raise PasswordRequired('PPK password required')
    if version==2:
        mackey=hashlib.sha1(b'putty-private-key-file-mac-key'+(pw if enc!=b'none' else b'')).digest()
        if enc!=b'none':
            aeskey=(hashlib.sha1(struct.pack('>I',0)+pw).digest()+hashlib.sha1(struct.pack('>I',1)+pw).digest())[:32]; iv=b'\0'*16
    else:
        mackey=b''
        if enc!=b'none':
            from argon2.low_level import hash_secret_raw,Type
            memory=int(fields['Argon2-Memory']); passes=int(fields['Argon2-Passes']); lanes=int(fields['Argon2-Parallelism'])
            if not (8<=memory<=65536 and 1<=passes<=10 and 1<=lanes<=8):
                return [c.status('PuTTY PPK','Argon2 parameters exceed local resource limits','limited','private_key')]
            mode={'Argon2d':Type.D,'Argon2i':Type.I,'Argon2id':Type.ID}.get(fields['Key-Derivation'])
            if mode is None: return [c.status('PuTTY PPK','Unsupported PPK key derivation')]
            derived=hash_secret_raw(pw,bytes.fromhex(fields['Argon2-Salt']),passes,memory,lanes,80,mode)
            aeskey,iv,mackey=derived[:32],derived[32:48],derived[48:]
    if enc!=b'none':
        decryptor=Cipher(algorithms.AES(aeskey),modes.CBC(iv)).decryptor()
        private=decryptor.update(private)+decryptor.finalize()
    message=b''.join(string(v) for v in (algorithm,enc,fields['Comment'].encode(),public,private))
    actual=hmac.new(mackey,message,hashlib.sha1 if version==2 else hashlib.sha256).hexdigest()
    if not hmac.compare_digest(actual,fields['Private-MAC'].lower()): raise ValueError('Invalid PPK MAC or password')
    pub=S.load_ssh_public_key(algorithm+b' '+base64.b64encode(public)); reader=Reader(private)
    if isinstance(pub,rsa.RSAPublicKey):
        d,p,q,iq=[reader.number() for _ in range(4)]
        key=rsa.RSAPrivateNumbers(p,q,d,rsa.rsa_crt_dmp1(d,p),rsa.rsa_crt_dmq1(d,q),iq,pub.public_numbers()).private_key()
    elif isinstance(pub,ec.EllipticCurvePublicKey): key=ec.derive_private_key(reader.number(),pub.curve)
    elif isinstance(pub,ed25519.Ed25519PublicKey): key=ed25519.Ed25519PrivateKey.from_private_bytes(reader.number().to_bytes(32,'big'))
    elif isinstance(pub,dsa.DSAPublicKey): key=dsa.DSAPrivateNumbers(reader.number(),pub.public_numbers()).private_key()
    else: return [c.status('PuTTY PPK','PPK algorithm not supported','unsupported','private_key')]
    if key.public_key().public_bytes(S.Encoding.DER,S.PublicFormat.SubjectPublicKeyInfo)!=pub.public_bytes(S.Encoding.DER,S.PublicFormat.SubjectPublicKeyInfo): raise ValueError('PPK keypair mismatch')
    r=key_record(key,c.name,f'PuTTY PPK v{version}'); r.properties.update(mac_valid=True,encrypted_on_disk=enc!=b'none')
    return [r]

def register(registry):
    registry.register('PuTTY PPK',lambda d:d.startswith(b'PuTTY-User-Key-File-'),parse,110)
