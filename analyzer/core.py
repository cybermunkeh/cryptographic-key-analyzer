from dataclasses import dataclass, field
import base64, json, re, hashlib, math, os, random
from datetime import datetime, timezone
from collections import Counter
import numpy as np
from scipy import stats
from cryptography import x509
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, x25519, dsa
from cryptography.hazmat.primitives.serialization import pkcs12

class PasswordRequired(ValueError): pass
class UnsupportedFormat(ValueError): pass
@dataclass
class Record:
    name: str
    format: str
    data: bytearray
    properties: dict = field(default_factory=dict)
    parameters: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    modulus: int | None = None
    public_id: str | None = None
    references: list = field(default_factory=list)
    source_path: str | None = None
    def wipe(self):
        self.data[:] = b'\0' * len(self.data)
        for v in self.parameters.values(): v[:] = b'\0' * len(v)
        self.parameters.clear()
        self.references.clear()
        self.source_path=None
    def report(self):
        return {'name': self.name, 'format': self.format, 'properties': self.properties, 'findings': self.findings,
                'statistics': statistics(self.data)}

def integer(n): return bytearray(n.to_bytes(max(1, (n.bit_length()+7)//8), 'big'))
def key_record(key, name, fmt, cert=None):
    private = hasattr(key, 'private_bytes')
    public = key.public_key() if private else key
    raw = key.private_bytes(S.Encoding.DER, S.PrivateFormat.PKCS8, S.NoEncryption()) if private else public.public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)
    r = Record(name, fmt, bytearray(raw), {'private': private,'role':'private_key' if private else 'public_key','status':'parsed'})
    pub = public.public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)
    r.public_id = hashlib.sha256(pub).hexdigest()
    r.properties['public_fingerprint_sha256'] = r.public_id
    if isinstance(public, rsa.RSAPublicKey):
        n = public.public_numbers(); r.modulus=n.n
        r.properties.update(algorithm='RSA', bits=public.key_size, exponent=n.e)
        r.parameters.update(n=integer(n.n), e=integer(n.e))
        if private:
            p=key.private_numbers()
            for k in ('d','p','q','dmp1','dmq1','iqmp'): r.parameters[k]=integer(getattr(p,k))
            good = p.p*p.q==n.n and n.e*p.d % math.lcm(p.p-1,p.q-1)==1 and p.dmp1==p.d%(p.p-1) and p.dmq1==p.d%(p.q-1) and p.iqmp*p.q%p.p==1
            r.properties['parameter_consistency']=good
            # OpenSSL private-key loading performs primality and RSA validation (unsafe_skip_rsa_key_validation is never used).
            r.properties['prime_validation']='OpenSSL validated during loading'
            if not good: r.findings.append(('CRITICAL','Inconsistent RSA parameters'))
        if public.key_size<2048: r.findings.append(('HIGH','RSA modulus below 2048 bits'))
        if n.e<65537: r.findings.append(('LOW','Unusual small public exponent'))
    elif isinstance(public, ec.EllipticCurvePublicKey):
        n=public.public_numbers(); ec.EllipticCurvePublicNumbers(n.x,n.y,public.curve).public_key()
        r.properties.update(algorithm='ECC',curve=public.curve.name,bits=public.key_size,security_bits_approx=min(256,public.key_size//2),point_valid=True)
        r.parameters.update(x=integer(n.x),y=integer(n.y))
        if private:
            value=key.private_numbers().private_value; r.parameters['private_scalar']=integer(value)
            r.properties['parameter_consistency']=ec.derive_private_key(value,public.curve).public_key().public_numbers()==n
        if public.key_size<224: r.findings.append(('HIGH','Small elliptic curve'))
    elif isinstance(public,(ed25519.Ed25519PublicKey,x25519.X25519PublicKey)):
        alg='Ed25519' if isinstance(public,ed25519.Ed25519PublicKey) else 'X25519'
        r.properties.update(algorithm=alg,bits=256,security_bits_approx=128,format_valid=True)
        r.parameters['public']=bytearray(public.public_bytes(S.Encoding.Raw,S.PublicFormat.Raw))
        if private:
            seed=key.private_bytes(S.Encoding.Raw,S.PrivateFormat.Raw,S.NoEncryption()); r.parameters['private']=bytearray(seed)
            cls=ed25519.Ed25519PrivateKey if alg=='Ed25519' else x25519.X25519PrivateKey
            r.properties['parameter_consistency']=cls.from_private_bytes(seed).public_key().public_bytes(S.Encoding.Raw,S.PublicFormat.Raw)==bytes(r.parameters['public'])
        r.properties['properties']='EdDSA signing; seed encoding' if alg=='Ed25519' else 'ECDH; scalar clamping; arbitrary public bytes do not prove contributory behavior'
        if alg=='X25519':
            try: x25519.X25519PrivateKey.generate().exchange(public)
            except ValueError: r.findings.append(('HIGH','X25519 low-order public key / null shared secret'))
    else:
        r.properties.update(algorithm=type(public).__name__,bits=getattr(public,'key_size',None))
        r.findings.append(('MEDIUM','Legacy or unsupported algorithm-specific validation'))
    if cert:
        r.properties['role']='certificate'
        now=datetime.now(timezone.utc)
        r.properties.update(subject=cert.subject.rfc4514_string(),issuer=cert.issuer.rfc4514_string(),valid_from=cert.not_valid_before_utc.isoformat(),valid_until=cert.not_valid_after_utc.isoformat(),signature_algorithm=cert.signature_algorithm_oid.dotted_string,certificate_sha256=hashlib.sha256(cert.public_bytes(S.Encoding.DER)).hexdigest())
        for typ in (x509.KeyUsage,x509.ExtendedKeyUsage):
            try: r.properties[typ.__name__]=str(cert.extensions.get_extension_for_class(typ).value)
            except x509.ExtensionNotFound: pass
        if now>cert.not_valid_after_utc: r.findings.append(('HIGH','Expired certificate'))
        if now<cert.not_valid_before_utc: r.findings.append(('MEDIUM','Certificate not yet valid'))
        try:
            if cert.signature_hash_algorithm and cert.signature_hash_algorithm.name in ('sha1','md5'):
                r.findings.append(('HIGH','Obsolete certificate signature hash'))
        except Exception:
            r.findings.append(('INCONCLUSIVE','Unknown certificate signature hash'))
        if cert.subject == cert.issuer:
            try:
                cert.verify_directly_issued_by(cert)
                r.properties['self_signature_valid'] = True
            except Exception:
                r.findings.append(('HIGH','Invalid self-issued certificate signature'))
        r.findings.append(('INCONCLUSIVE','Certificate trust chain and revocation are not checked offline'))
    return r

def decode64(s):
    return base64.b64decode(s+'='*((-len(s))%4),altchars=b'-_',validate=True)
def raw_record(data,name,fmt):
    r=Record(name,fmt,bytearray(data),{'algorithm':'Unspecified material','bits':len(data)*8,'role':'other_secret','status':'unclassified'})
    r.parameters['material']=bytearray(data)
    if len(data) not in (16,24,32,48,64): r.findings.append(('INCONCLUSIVE','Raw length does not establish a symmetric algorithm'))
    if len(set(data))<=1: r.findings.append(('MEDIUM','Constant material; statistical observation'))
    return r

def is_der(data):
    """Recognize a complete ASN.1 SEQUENCE by length, not one magic byte."""
    if len(data)<2 or data[0]!=0x30: return False
    length=data[1]
    if length<128: return length+2==len(data)
    count=length&127
    return 0<count<=4 and len(data)>=2+count and int.from_bytes(data[2:2+count],'big')+2+count==len(data)

def import_data(data,name='memory',password=None,force_raw=False):
    """Stable application seam; parsers are discovered independently of this core."""
    from .parsers import get_registry
    return get_registry().parse(data,name,password,force_raw=force_raw)

def _legacy_import_data(data,name='memory',password=None,force_raw=False):
    if not data: raise ValueError('Empty file')
    if len(data)>16*1024*1024: raise ValueError('File exceeds 16 MiB analysis limit')
    if force_raw: return [raw_record(data,name,'Binary raw (explicit)')]
    text=data.decode('utf-8',errors='replace').strip()
    pw=password.encode() if isinstance(password,str) else password
    if text.startswith('{'):
        obj=json.loads(text); entries=obj.get('keys',[obj]); result=[]
        for i,j in enumerate(entries):
            num=lambda k:int.from_bytes(decode64(j[k]),'big')
            if j['kty']=='oct': result.append(raw_record(decode64(j['k']),name,'JWK oct')); continue
            if j['kty']=='RSA':
                pub=rsa.RSAPublicNumbers(num('e'),num('n'))
                if 'd' in j:
                    p,q=num('p'),num('q'); d=num('d')
                    key=rsa.RSAPrivateNumbers(p,q,d,num('dp') if 'dp' in j else d%(p-1),num('dq') if 'dq' in j else d%(q-1),num('qi') if 'qi' in j else pow(q,-1,p),pub).private_key()
                else: key=pub.public_key()
            elif j['kty']=='EC':
                curve={'P-256':ec.SECP256R1,'P-384':ec.SECP384R1,'P-521':ec.SECP521R1}[j['crv']]()
                pub=ec.EllipticCurvePublicNumbers(num('x'),num('y'),curve).public_key()
                key=ec.derive_private_key(num('d'),curve) if 'd' in j else pub
                if 'd' in j and key.public_key().public_numbers()!=pub.public_numbers(): raise ValueError('JWK public/private mismatch')
            elif j['kty']=='OKP':
                a,b={'Ed25519':(ed25519.Ed25519PrivateKey,ed25519.Ed25519PublicKey),'X25519':(x25519.X25519PrivateKey,x25519.X25519PublicKey)}[j['crv']]
                key=a.from_private_bytes(decode64(j['d'])) if 'd' in j else b.from_public_bytes(decode64(j['x']))
                if 'd' in j and key.public_key().public_bytes(S.Encoding.Raw,S.PublicFormat.Raw)!=decode64(j['x']): raise ValueError('JWK public/private mismatch')
            else: raise ValueError('Unsupported JWK type')
            result.append(key_record(key,name,'JWK'))
        return result
    if re.search(r'^\s*(PrivateKey|PublicKey|PresharedKey)\s*=',text,re.M):
        result=[]
        for k,v in re.findall(r'^\s*(PrivateKey|PublicKey|PresharedKey)\s*=\s*(\S+)',text,re.M):
            raw=base64.b64decode(v,validate=True)
            if len(raw)!=32: raise ValueError('WireGuard keys must contain exactly 32 bytes')
            if k=='PresharedKey': r=raw_record(raw,name+':'+k,'WireGuard PSK')
            else:
                cls=x25519.X25519PrivateKey if k=='PrivateKey' else x25519.X25519PublicKey
                key=cls.from_private_bytes(raw) if k=='PrivateKey' else cls.from_public_bytes(raw)
                r=key_record(key,name+':'+k,'WireGuard')
            result.append(r)
        return result
    if '<key>' in text or '<cert>' in text:
        result=[]
        for i,block in enumerate(re.findall(r'<(?:key|cert)>\s*(.*?)\s*</(?:key|cert)>',text,re.S)):
            result+=import_data(block.encode(),name+f':inline{i}',pw)
        return result
    if text.startswith('PuTTY-User-Key-File-'):
        raise UnsupportedFormat('PPK is not supported. Export to OpenSSH manually using PuTTY.')
    if text.startswith('-----BEGIN PGP') or data[0] in (0x94,0x95,0x96,0x98,0x99,0x9a,0xc5,0xc6):
        import pgpy
        try: k,_=pgpy.PGPKey.from_blob(data)
        except Exception:
            if text.startswith('-----BEGIN PGP'): raise ValueError('Malformed OpenPGP key') from None
        else:
            if k.is_protected:
                if pw is None: raise PasswordRequired('OpenPGP password required')
                try:
                    with k.unlock(pw.decode()): pass
                except Exception: raise ValueError('Invalid OpenPGP password') from None
            return [Record(name,'OpenPGP (metadata)',bytearray(data),{'algorithm':str(k.key_algorithm),'bits':k.key_size,'fingerprint':str(k.fingerprint),'protected':k.is_protected,'private':not k.is_public},findings=[('INCONCLUSIVE','OpenPGP metadata only; algorithm-specific validation unavailable')])]
    if data[:4]==b'\xfe\xed\xfe\xed':
        import jks
        if pw is None: raise PasswordRequired('JKS password required')
        store=jks.KeyStore.loads(data,pw.decode()); result=[]
        for alias,k in store.private_keys.items(): result+=import_data(k.pkey_pkcs8,name+':'+alias)
        for alias,c in store.certs.items(): result+=import_data(c.cert,name+':'+alias)
        return result
    blocks=re.findall(rb'-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----',data,re.S)
    if len(blocks)>1:
        result=[]
        for block in re.finditer(rb'-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----',data,re.S): result+=import_data(block.group(),name,pw)
        return result
    if b'ENCRYPTED' in data and pw is None: raise PasswordRequired('Encrypted key')
    if text.startswith(('ssh-','ecdsa-','sk-')):
        return [key_record(S.load_ssh_public_key(data),name,'OpenSSH public')]
    if text.startswith('-----BEGIN OPENSSH'):
        try: return [key_record(S.load_ssh_private_key(data,pw),name,'OpenSSH private')]
        except (ValueError,TypeError) as e:
            if pw is None: raise PasswordRequired('OpenSSH password required') from e
            raise ValueError('Invalid OpenSSH key or password') from e
    if text.startswith('-----BEGIN') or is_der(data):
        pem=text.startswith('-----BEGIN')
        try:
            cert=(x509.load_pem_x509_certificate if pem else x509.load_der_x509_certificate)(data)
            return [key_record(cert.public_key(),name,'X.509',cert)]
        except ValueError: pass
        for loader in ((S.load_pem_private_key,S.load_pem_public_key) if pem else (S.load_der_private_key,S.load_der_public_key)):
            try:
                if 'private' in loader.__name__:
                    try: key=loader(data,password=pw)
                    except TypeError:
                        if pw is None: raise
                        key=loader(data,password=None)
                else: key=loader(data)
                return [key_record(key,name,'PEM' if pem else 'DER / PKCS#8')]
            except TypeError as e:
                if pw is None and 'password' in str(e).lower(): raise PasswordRequired('Password required') from e
            except ValueError: pass
        if not pem:
            try:
                k,c,chain=pkcs12.load_key_and_certificates(data,pw)
                result=([key_record(k,name,'PKCS#12')] if k else [])
                for cert in ([c] if c else [])+list(chain or []): result.append(key_record(cert.public_key(),name,'X.509',cert))
                return result
            except ValueError as e:
                if pw is None: raise PasswordRequired('PKCS#12 password required or invalid DER') from e
        raise ValueError('Invalid key, unsupported structure, or wrong password')
    compact=re.sub(r'\s','',text)
    if re.fullmatch(r'(?:0x)?[0-9a-fA-F]+',compact) and len(compact.removeprefix('0x'))%2==0:
        return [raw_record(bytes.fromhex(compact.removeprefix('0x')),name,'HEX')]
    if re.fullmatch(r'[A-Za-z0-9+/]+={0,2}',compact) and len(compact)%4==0:
        return [raw_record(base64.b64decode(compact,validate=True),name,'Base64')]
    if re.search(r'^(?:client|dev |remote |key |cert )',text,re.M): raise UnsupportedFormat('OpenVPN external references are not followed. Import referenced files explicitly.')
    return [raw_record(data,name,'Binary raw')]

def statistics(data):
    a=np.frombuffer(data,dtype=np.uint8); n=len(a)
    if not n: return {}
    counts=np.bincount(a,minlength=256); p=counts[counts>0]/n; bits=np.unpackbits(a); balance=float(bits.mean())
    chi=float(((counts-n/256)**2/(n/256)).sum())
    n1=int(bits.sum()); n0=len(bits)-n1; runs=int(1+np.count_nonzero(bits[1:]!=bits[:-1]))
    mu=1+2*n0*n1/len(bits); var=2*n0*n1*(2*n0*n1-len(bits))/(len(bits)**2*(len(bits)-1)) if len(bits)>1 else 0
    z=(runs-mu)/math.sqrt(var) if var>0 else None
    # Descriptive repetition screening; no raw windows are included in reports.
    sample=a[:131072]
    period=next((k for k in range(1,min(65,len(sample)//2+1)) if np.array_equal(sample[k:],sample[:-k])),None)
    b=bits[:65536]
    if len(b)>=16:
        windows=np.lib.stride_tricks.sliding_window_view(b,16) @ (1 << np.arange(15,-1,-1))
        frequency=np.bincount(windows,minlength=65536)
        repeats=int(np.count_nonzero(frequency>1)); most=int(frequency.max())
    else: repeats=0; most=0
    ac=[]
    for lag in (1,2,8,16,32):
        if n>lag and a[:-lag].std() and a[lag:].std(): ac.append((lag,float(np.corrcoef(a[:-lag],a[lag:])[0,1])))
    return {'bytes':n,'shannon_bits_per_byte':float(-(p*np.log2(p)).sum()),'empirical_min_entropy':float(-np.log2(p.max())), 'bit_balance':balance,'chi_square':chi,'chi_square_p':float(stats.chi2.sf(chi,255)) if n>=1280 else None,'runs':runs,'runs_z':z if n0>=10 and n1>=10 else None,'serial_correlation':float(np.corrcoef(a[:-1],a[1:])[0,1]) if n>2 and np.std(a[:-1]) and np.std(a[1:]) else None,'byte_autocorrelation_by_lag':ac,'byte_period_up_to_64':period,'repeated_16bit_window_types':repeats,'most_common_16bit_window_count':most,'repetition_screening_bits':len(b),'confidence':'Limited sample: INCONCLUSIVE' if n<1280 else 'Screening only; not proof of cryptographic security','reference':'Uniform bytes: H=8, balance=0.5, chi-square expectation=255; chi-square requires >=1280 bytes; runs normal approximation requires >=10 of each bit','interpretation':'Serialization headers and mathematical parameters are not IID random bytes; overlapping window counts are descriptive, not independent trials'}

def audit(records):
    findings=[]
    for i,r in enumerate(records):
        findings.extend((sev,r.name,msg) for sev,msg in r.findings)
        for s in records[:i]:
            if r.data==s.data: findings.append(('INFO',r.name,'Identical material (reuse context unknown): '+s.name))
            elif r.public_id and r.public_id==s.public_id: findings.append(('INFO',r.name,'Same public key: '+s.name))
            if r.modulus and s.modulus:
                g=math.gcd(r.modulus,s.modulus)
                if r.modulus==s.modulus: findings.append(('MEDIUM',r.name,'Identical RSA modulus: '+s.name))
                elif g>1: findings.append(('CRITICAL',r.name,'Shared RSA prime factor: '+s.name))
            shared=[k for k,v in r.parameters.items() if len(v)>=16 and any(v==w for w in s.parameters.values())]
            if shared: findings.append(('INFO',r.name,'Identical parameter(s): '+', '.join(shared)+' with '+s.name))
            if not r.public_id and not s.public_id and r.data!=s.data and min(len(r.data),len(s.data))>=32:
                if r.data[:16]==s.data[:16] or r.data[-16:]==s.data[-16:]:
                    findings.append(('LOW',r.name,'Shared 16-byte raw prefix/suffix with '+s.name+'; context-dependent observation'))
    return findings

def reference(kind,size,seed=1,bias=.5,constant=0):
    if not 1<=size<=1048576 or not 0<=bias<=1 or not 0<=constant<=size: raise ValueError('Invalid generator size, bias, or prefix')
    rng=random.Random(seed)
    if kind=='OS CSPRNG': out=os.urandom(size)
    elif kind=='Mersenne Twister (TEST)': out=rng.randbytes(size)
    elif kind=='Counter (TEST)': out=bytes(i%256 for i in range(size))
    elif kind=='Pattern (TEST)': out=(b'\xaa\x55'*(size//2+1))[:size]
    elif kind=='Biased (TEST)': out=np.packbits([rng.random()<bias for _ in range(size*8)]).tobytes()
    elif kind=='Small seed (TEST)': out=random.Random(seed%256).randbytes(size)
    elif kind=='LFSR (TEST)':
        state=seed&65535 or 1; b=[]
        for _ in range(size*8):
            b.append(state&1); state=(state>>1)|(((state^(state>>2)^(state>>3)^(state>>5))&1)<<15)
        out=np.packbits(b).tobytes()
    else: raise ValueError('Unknown reference generator')
    out=b'\x00'*min(constant,size)+out[min(constant,size):]
    r=raw_record(out,kind,'Reference')
    r.properties['generator']=kind
    if kind!='OS CSPRNG' or constant:
        r.findings.append(('INFO','Synthetic test data; generator or fixed prefix is unsuitable for production keys'))
    return r
