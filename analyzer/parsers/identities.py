import re
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric import ed25519,x25519
from ..core import key_record
from .standard import text

def tailscale(data,c):
    match=re.fullmatch(r'(privkey|nodekey|mkey|discokey):([0-9a-fA-F]+)',text(data))
    kind,hexdata=match.groups(); raw=bytes.fromhex(hexdata)
    if len(raw)!=32: raise ValueError('Invalid Tailscale key length')
    key=x25519.X25519PrivateKey.from_private_bytes(raw) if kind=='privkey' else x25519.X25519PublicKey.from_public_bytes(raw)
    r=key_record(key,c.name,'Tailscale typed key'); r.properties['identity_validation']='Key format only; device/state ownership and trust are not verified'
    if not any(raw): r.findings.append(('HIGH','All-zero Tailscale key'))
    return [r]

def zerotier(data,c):
    parts=text(data).split(':')
    if len(parts) not in (3,4) or parts[1]!='0': return [c.status('ZeroTier','Unsupported ZeroTier identity type')]
    pub=bytes.fromhex(parts[2]); private=bytes.fromhex(parts[3]) if len(parts)==4 else None
    if len(pub)!=64 or private is not None and len(private)!=64:
        return [c.status('ZeroTier','Only the type-0 64-byte key-set encoding is supported')]
    result=[]
    for offset,priv_cls,pub_cls in [(0,x25519.X25519PrivateKey,x25519.X25519PublicKey),(32,ed25519.Ed25519PrivateKey,ed25519.Ed25519PublicKey)]:
        key=priv_cls.from_private_bytes(private[offset:offset+32]) if private is not None else pub_cls.from_public_bytes(pub[offset:offset+32])
        r=key_record(key,c.name+f':component[{offset//32}]','ZeroTier identity type 0')
        if private is not None:
            match=key.public_key().public_bytes(S.Encoding.Raw,S.PublicFormat.Raw)==pub[offset:offset+32]
            r.properties['identity_component_consistency']=match
            if not match: r.findings.append(('HIGH','ZeroTier public/private component mismatch'))
            r.parameters['identity_public_component']=bytearray(pub[offset:offset+32])
        r.findings.append(('INCONCLUSIVE','ZeroTier address/hashcash derivation and network trust are not verified'))
        result.append(r)
    return result

def register(registry):
    registry.register('Tailscale typed key',lambda d:bool(re.fullmatch(r'(?:privkey|nodekey|mkey|discokey):[0-9a-fA-F]+',text(d))),tailscale,110)
    registry.register('ZeroTier identity',lambda d:bool(re.match(r'^[0-9a-fA-F]{10}:\d+:',text(d))),zerotier,110)
