import pgpy
from contextlib import nullcontext
from cryptography.hazmat.primitives.asymmetric import rsa,ec
from ..core import key_record,PasswordRequired
from .standard import text

def pgp(data,c):
    if text(data).startswith('-----BEGIN PGP SIGNATURE-----'):
        try: signature=pgpy.PGPSignature.from_blob(data)
        except Exception: raise ValueError('Malformed OpenPGP signature') from None
        r=c.material(bytes(signature),'OpenPGP signature','signature',status='unverified')
        r.findings.append(('INCONCLUSIVE','Detached OpenPGP signature recognized; message, signature and signer trust are not verified'))
        return [r]
    try: key,_=pgpy.PGPKey.from_blob(data)
    except Exception:
        if text(data).startswith('-----BEGIN PGP'): raise ValueError('Invalid OpenPGP') from None
        return None
    if key.is_protected and c.password is None: raise PasswordRequired('OpenPGP password required')
    result=[]
    try:
        with key.unlock(c.password.decode()) if key.is_protected else nullcontext():
            for i,part in enumerate([key]+list(key.subkeys.values())):
                material=part._key.keymaterial
                if hasattr(material,'n') and hasattr(material,'e'):
                    pub=rsa.RSAPublicNumbers(int(material.e),int(material.n))
                    if part.is_public: k=pub.public_key()
                    else:
                        p,q,d=int(material.p),int(material.q),int(material.d)
                        k=rsa.RSAPrivateNumbers(p,q,d,rsa.rsa_crt_dmp1(d,p),rsa.rsa_crt_dmq1(d,q),rsa.rsa_crt_iqmp(p,q),pub).private_key()
                    r=key_record(k,c.name+f':key[{i}]','OpenPGP RSA')
                    r.properties['openpgp_fingerprint']=str(part.fingerprint)
                    r.findings.append(('INCONCLUSIVE','OpenPGP certifications, revocation and trust are not verified'))
                elif hasattr(material,'oid') and material.oid.name in ('NIST_P256','NIST_P384','NIST_P521','SECP256K1'):
                    curve={'NIST_P256':ec.SECP256R1,'NIST_P384':ec.SECP384R1,'NIST_P521':ec.SECP521R1,'SECP256K1':ec.SECP256K1}[material.oid.name]()
                    pub=ec.EllipticCurvePublicNumbers(int(material.p.x),int(material.p.y),curve).public_key()
                    k=pub if part.is_public else ec.derive_private_key(int(material.s),curve)
                    if not part.is_public and k.public_key().public_numbers()!=pub.public_numbers(): raise ValueError('OpenPGP EC pair mismatch')
                    r=key_record(k,c.name+f':key[{i}]','OpenPGP ECC')
                    r.properties['openpgp_fingerprint']=str(part.fingerprint)
                    r.findings.append(('INCONCLUSIVE','OpenPGP certifications, revocation and trust are not verified'))
                else:
                    r=c.status('OpenPGP','Key algorithm recognized by PGPy; extraction/validation is unsupported for this algorithm','partial','public_key' if part.is_public else 'private_key')
                    r.properties.update(openpgp_algorithm=str(part.key_algorithm),openpgp_fingerprint=str(part.fingerprint))
                result.append(r)
    except Exception:
        for r in result: r.wipe()
        raise ValueError('OpenPGP unlock or parameter validation failed') from None
    return result

def java(data,c):
    import jks
    if c.password is None: raise PasswordRequired('Java KeyStore password required')
    store=jks.KeyStore.loads(data,c.password.decode()); result=[]
    for i,k in enumerate(store.private_keys.values()):
        if not k.is_decrypted():
            result.append(c.status('Java KeyStore','Entry uses a different password; import/decrypt that entry separately','encrypted','private_key')); continue
        result.extend(c.child(k.pkey_pkcs8,f'private[{i}]'))
        for j,(_,der) in enumerate(k.cert_chain): result.extend(c.child(der,f'chain[{i},{j}]'))
    for i,cert in enumerate(store.certs.values()): result.extend(c.child(cert.cert,f'certificate[{i}]'))
    for i,k in enumerate(store.secret_keys.values()):
        if not k.is_decrypted(): result.append(c.status('Java KeyStore','Encrypted secret entry uses an unavailable password','encrypted','symmetric_key'))
        else: result.append(c.material(k.key,'Java KeyStore secret','symmetric_key',label=f'secret[{i}]'))
    return result

def register(registry):
    registry.register('OpenPGP',lambda d:text(d).startswith('-----BEGIN PGP') or (bool(d) and d[0] in (0x94,0x95,0x96,0x98,0x99,0x9a,0xc5,0xc6)),pgp,105)
    registry.register('Java KeyStore',lambda d:d[:4] in (b'\xfe\xed\xfe\xed',b'\xce\xce\xce\xce'),java,105)
