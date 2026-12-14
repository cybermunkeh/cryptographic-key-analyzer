import base64, hashlib, hmac, struct
import json
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa,ec
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes

def make_parser_samples(material):
    import yaml
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import pkcs7
    from sample_factory import b64
    key=S.load_pem_private_key(material['rsa-pkcs8.pem'][0],None)
    pem=material['rsa-pkcs8.pem'][0].decode(); cert=x509.load_pem_x509_certificate(material['certificate.pem'][0])
    otp='otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP'
    token=b64(b'{"alg":"HS256"}')+'.'+b64(b'{"sub":"synthetic-only"}')+'.'+b64(b'\x11'*32)
    config={'private_key':pem,'sha256':'aa'*32,'otp':otp}
    static=b'-----BEGIN OpenVPN Static key V1-----\n'+bytes(range(256)).hex().encode()+b'\n-----END OpenVPN Static key V1-----\n'
    blob=make_blob(key)
    result={
        'config.json':json.dumps(config,indent=2).encode(),
        'config.yaml':yaml.safe_dump(config).encode(),
        'config.env':('PRIVATE_KEY='+json.dumps(pem)+'\nHASH='+'aa'*32+'\n').encode(),
        'config.toml':('private_key = """'+pem+'"""\n').encode(),
        'config.ini':('[secrets]\nprivate_key = '+pem.replace('\n','\n ')+'\n').encode(),
        'kubernetes.yaml':yaml.safe_dump({'apiVersion':'v1','kind':'Secret','data':{'tls.key':base64.b64encode(pem.encode()).decode()}}).encode(),
        'ipsec.secrets':b': PSK "synthetic-only"\n: RSA rsa-pkcs8.pem\n',
        'swanctl.conf':b'secrets {\n ike-test {\n secret = 0x00112233\n }\n}\n',
        'tls-auth.key':static,
        'tls-crypt.ovpn':b'client\n<tls-crypt>\n'+static+b'</tls-crypt>\nkey rsa-pkcs8.pem\n',
        'authorized_keys':material['rsa.pub'][0]+b' synthetic\n'+material['rsa.pub'][0]+b' duplicate\n',
        'known_hosts':b'example.invalid '+material['rsa.pub'][0]+b'\n',
        'token.jwt':token.encode(),
        'totp.txt':otp.encode(),
        'tailscale-state.json':json.dumps({'_machinekey':base64.b64encode(('privkey:'+bytes(range(32)).hex()).encode()).decode()}).encode(),
        'rsa.snk':blob,
        'rsa.pvk':struct.pack('<6I',0xb0b5f11e,0,2,0,0,len(blob))+blob,
    }
    for version in (2,3):
        result[f'rsa-v{version}.ppk']=ppk_fixture(key,version)
        result[f'rsa-v{version}-encrypted.ppk']=ppk_fixture(key,version,b'test-only')
    csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key,hashes.SHA256())
    result['request.csr']=csr.public_bytes(S.Encoding.PEM)
    result['signed.p7b']=pkcs7.PKCS7SignatureBuilder().set_data(b'synthetic payload').add_signer(cert,key,hashes.SHA256()).sign(S.Encoding.DER,[])
    return result

def make_blob(key,private=True):
    n=key.private_numbers(); pub=n.public_numbers; size=key.key_size//8
    result=struct.pack('<BBHIIII',7 if private else 6,2,0,0x2400,0x32415352 if private else 0x31415352,key.key_size,pub.e)+pub.n.to_bytes(size,'little')
    if private:
        for value,width in [(n.p,size//2),(n.q,size//2),(n.dmp1,size//2),(n.dmq1,size//2),(n.iqmp,size//2),(n.d,size)]: result+=value.to_bytes(width,'little')
    return result

def ppk_fixture(key,version=3,password=None):
    # Independent fixture encoder from the published PPK framing specification.
    def string(b): return struct.pack('>I',len(b))+b
    def integer(n):
        b=n.to_bytes((n.bit_length()+7)//8,'big')
        return string((b'\0' if b and b[0]&128 else b'')+b)
    ssh=key.public_key().public_bytes(S.Encoding.OpenSSH,S.PublicFormat.OpenSSH).split()
    alg=ssh[0]; pub=base64.b64decode(ssh[1]); comment=b'SYNTHETIC ONLY'; extra=[]
    if isinstance(key,rsa.RSAPrivateKey):
        n=key.private_numbers(); private=b''.join(integer(x) for x in (n.d,n.p,n.q,n.iqmp))
    elif isinstance(key,ec.EllipticCurvePrivateKey): private=integer(key.private_numbers().private_value)
    else: private=integer(int.from_bytes(key.private_bytes(S.Encoding.Raw,S.PrivateFormat.Raw,S.NoEncryption()),'big'))
    enc=b'aes256-cbc' if password else b'none'; pw=password or b''
    if password: private+=b'\x42'*((-len(private))%16)
    if version==2:
        mackey=hashlib.sha1(b'putty-private-key-file-mac-key'+pw).digest()
        aeskey=(hashlib.sha1(b'\0\0\0\0'+pw).digest()+hashlib.sha1(b'\0\0\0\1'+pw).digest())[:32]; iv=b'\0'*16
    elif password:
        from argon2.low_level import hash_secret_raw,Type
        salt=b'0123456789abcdef'; output=hash_secret_raw(pw,salt,2,8192,1,80,Type.ID)
        aeskey,iv,mackey=output[:32],output[32:48],output[48:]
        extra=['Key-Derivation: Argon2id','Argon2-Memory: 8192','Argon2-Passes: 2','Argon2-Parallelism: 1','Argon2-Salt: '+salt.hex()]
    else: mackey=b''
    mac=hmac.new(mackey,b''.join(string(x) for x in (alg,enc,comment,pub,private)),hashlib.sha1 if version==2 else hashlib.sha256).hexdigest()
    if password:
        cipher=Cipher(algorithms.AES(aeskey),modes.CBC(iv)).encryptor(); private=cipher.update(private)+cipher.finalize()
    return ('\n'.join([f'PuTTY-User-Key-File-{version}: '+alg.decode(),'Encryption: '+enc.decode(),'Comment: '+comment.decode(),'Public-Lines: 1',base64.b64encode(pub).decode()]+extra+['Private-Lines: 1',base64.b64encode(private).decode(),'Private-MAC: '+mac])+'\n').encode()

