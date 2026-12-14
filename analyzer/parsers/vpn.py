import base64
import re
import shlex
from cryptography.hazmat.primitives.asymmetric import x25519
from ..core import key_record
from .standard import text

def reference_record(c,fmt,path,purpose):
    r=c.status(fmt,'External file reference is pending explicit user approval','pending_reference')
    r.references.append({'path':path,'purpose':purpose})
    r.properties['reference_count']=1
    return r

def wireguard(data,c):
    records=[]
    for i,m in enumerate(re.finditer(r'^\s*(PrivateKey|PublicKey|PresharedKey)\s*=\s*([^#;\s]+)',text(data),re.M)):
        kind,value=m.groups(); raw=base64.b64decode(value,validate=True)
        if len(raw)!=32: raise ValueError('WireGuard keys must be 32 bytes')
        if kind=='PresharedKey': r=c.material(raw,'WireGuard PSK','symmetric_key','WireGuard preshared key',f'{kind}[{i}]')
        else:
            key=x25519.X25519PrivateKey.from_private_bytes(raw) if kind=='PrivateKey' else x25519.X25519PublicKey.from_public_bytes(raw)
            r=key_record(key,c.name+f':{kind}[{i}]','WireGuard')
        records.append(r)
    return records

STATIC=re.compile(r'-----BEGIN OpenVPN Static key V1-----\s*(.*?)\s*-----END OpenVPN Static key V1-----',re.S)

def static_key(data,c):
    m=STATIC.search(text(data))
    if not m: return [c.status('OpenVPN','Unknown or unsupported OpenVPN key envelope')]
    raw=bytes.fromhex(re.sub(r'\s','',m[1]))
    if len(raw)!=256: raise ValueError('OpenVPN static key V1 must be 256 bytes')
    r=c.material(raw,'OpenVPN Static key V1','symmetric_key','OpenVPN static key (usage determined by configuration)')
    r.parameters.clear()
    for i in range(4): r.parameters[f'slot_{i}']=bytearray(raw[i*64:(i+1)*64])
    r.properties['layout']='Four 64-byte slots; effective cipher/HMAC use depends on mode and configuration'
    return [r]

def openvpn(data,c):
    t=text(data)
    if STATIC.search(t) and not re.search(r'<(?:tls-auth|tls-crypt|secret)>',t): return static_key(data,c)
    if t.startswith('-----BEGIN OpenVPN tls-crypt-v2'):
        return [c.status('OpenVPN tls-crypt-v2','Recognized wrapped tls-crypt-v2 key; unwrapping is not implemented','encrypted','symmetric_key')]
    records=[]
    pattern=re.compile(r'<(key|cert|ca|extra-certs|tls-auth|tls-crypt|tls-crypt-v2|secret|pkcs12|auth-user-pass)>\s*(.*?)\s*</\1>',re.S|re.I)
    for i,m in enumerate(pattern.finditer(t)):
        kind,body=m.groups(); kind=kind.lower()
        if kind=='auth-user-pass': records.append(c.material(body.encode(),'OpenVPN credentials','other_secret',label=f'{kind}[{i}]')); continue
        if kind=='pkcs12': body=base64.b64decode(re.sub(r'\s','',body),validate=True)
        else: body=body.encode()
        records.extend(c.child(body,f'{kind}[{i}]'))
    remainder=pattern.sub('',t)
    for line in remainder.splitlines():
        if not line.strip() or line.lstrip().startswith(('#',';')): continue
        tokens=shlex.split(line,comments=True,posix=False)
        if tokens and tokens[0] in ('key','cert','ca','extra-certs','tls-auth','tls-crypt','tls-crypt-v2','secret','pkcs12','auth-user-pass') and len(tokens)>1 and tokens[1]!='[inline]':
            records.append(reference_record(c,'OpenVPN reference',tokens[1].strip('"\''),tokens[0]))
    return records

def secret_bytes(value):
    value=value.strip()
    if value.startswith('0x'): return bytes.fromhex(value[2:])
    if value.startswith('0s'): return base64.b64decode(value[2:],validate=True)
    if len(value)>=2 and value[0]==value[-1] and value[0] in ('"',"'"): value=value[1:-1]
    return value.encode()

def ipsec(data,c):
    t=text(data); records=[]; stack=[]
    # ipsec.secrets line format. Identities are deliberately not copied into reports.
    for i,line in enumerate(t.splitlines()):
        if line.lstrip().startswith('#'): continue
        match=re.match(r'.*?\s*:\s*(PSK|EAP|XAUTH|RSA|ECDSA|PIN|P12)\s+(.+)',line,re.I)
        if match:
            kind,value=match.groups(); kind=kind.upper(); parts=shlex.split(value,comments=True)
            if not parts: continue
            if kind in ('RSA','ECDSA','P12'):
                records.append(reference_record(c,'IPsec reference',parts[0],kind))
                if len(parts)>1: records.append(c.material(parts[1].encode(),'IPsec key password','other_secret',label=f'password[{i}]'))
            else: records.append(c.material(secret_bytes(value),'IPsec / strongSwan', 'symmetric_key' if kind=='PSK' else 'other_secret',label=f'{kind}[{i}]'))
            continue
        if line.strip().startswith('include '):
            path=line.strip()[8:].strip().strip('"\''); records.append(reference_record(c,'strongSwan include',path,'include')); continue
    # strongswan.conf block syntax: brace-aware and quote-aware, including one-line sections.
    lexer=shlex.shlex(t,posix=True,punctuation_chars='{}='); lexer.whitespace=' \t\r'; lexer.commenters='#'; tokens=list(lexer); i=0
    while i<len(tokens):
        token=tokens[i]
        if token=='\n': i+=1; continue
        if token=='}':
            if stack: stack.pop()
            i+=1; continue
        if i+1<len(tokens) and tokens[i+1]=='{': stack.append(token); i+=2; continue
        if i+1<len(tokens) and tokens[i+1]=='=':
            field=token.lower(); i+=2; values=[]
            while i<len(tokens) and tokens[i] not in ('\n','}'):
                if i+1<len(tokens) and tokens[i+1]=='=': break
                values.append(tokens[i]); i+=1
            value=' '.join(values).strip(); context='.'.join(stack).lower()
            if field=='secret' and 'secrets' in stack:
                role='symmetric_key' if any(s.startswith(('ike','ppk')) for s in stack) else 'other_secret'
                records.append(c.material(secret_bytes(value),'strongSwan secret',role,label=f'secret[{len(records)}]'))
            elif field in ('file','certs','cacerts','leftcert','rightcert','leftsigkey','rightsigkey'):
                for path in value.split(','):
                    if path.strip() and not path.strip().startswith(('%','0x')): records.append(reference_record(c,'strongSwan reference',path.strip(),field))
            continue
        i+=1
    return records

def register(registry):
    registry.register('WireGuard',lambda d:bool(re.search(r'^\s*\[(?:Interface|Peer)\]',text(d),re.M)) and bool(re.search(r'\b(?:PrivateKey|PublicKey|PresharedKey)\s*=',text(d))),wireguard,105)
    registry.register('OpenVPN',lambda d:('OpenVPN Static key' in text(d) or 'OpenVPN tls-crypt-v2' in text(d) or bool(re.search(r'<(?:key|cert|ca|tls-auth|tls-crypt|secret)>|^\s*(?:client|dev\s|remote\s|tls-auth\s|tls-crypt\s|pkcs12\s|key\s|cert\s)',text(d),re.M))),openvpn,100)
    registry.register('IPsec / strongSwan',lambda d:bool(re.search(r':\s*(?:PSK|RSA|ECDSA|EAP|XAUTH|PIN|P12)\s|^\s*(?:secrets|connections|authorities)\s*\{|^\s*(?:conn |config setup|include )',text(d),re.M)),ipsec,100)
