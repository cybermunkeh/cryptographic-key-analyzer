"""Safe structured configuration extraction. No evaluation, expansion or includes."""
import base64
import configparser
import io
import json
import re
import tomllib
import yaml
from .standard import text,PEM,SSH
from ..core import is_der

class RestrictedYAML(yaml.SafeLoader):
    def compose_node(self,parent,index):
        if self.check_event(yaml.AliasEvent): raise ValueError('YAML aliases are unsupported')
        return super().compose_node(parent,index)

def role_for(label):
    key=label.lower().replace('-','_').replace('.','_')
    if re.search(r'(?:sha\d*|md5|hash|digest)',key): return 'hash'
    if re.search(r'(signature|(?:^|_)sig(?:$|_))',key): return 'signature'
    if re.search(r'(totp|hotp|otp_secret|seed|mnemonic)',key): return 'seed'
    if re.search(r'(public_?key|publickey|ssh_public)',key): return 'public_key'
    if re.search(r'(private_?key|privatekey)',key): return 'private_key'
    if re.search(r'(?:aes|psk|preshared|symmetric|hmac)',key): return 'symmetric_key'
    return 'other_secret'

INTERESTING=re.compile(r'key|secret|password|token|credential|seed|signature|digest|hash|sha256|sha512|md5|cert|\bcsr\b|mnemonic|totp|hotp',re.I)
REFERENCE=re.compile(r'(?:key|cert|secret|ca|credential)(?:_file|_path)$|(?:private_key_file|certificate_file)$',re.I)

def extract(value,c,label,required=False,decode_candidate=True):
    if not isinstance(value,(str,bytes)): return []
    raw=value.encode() if isinstance(value,str) else value; t=text(raw); role=role_for(label)
    if not raw: return []
    if REFERENCE.search(label):
        from .vpn import reference_record
        return [reference_record(c,'Configuration reference',t,label)]
    native=(PEM.search(raw) or SSH.search(t) or t.startswith(('otpauth:','otpauth-migration:','privkey:','nodekey:','mkey:','discokey:','PuTTY-User-Key-File-')) or is_der(raw))
    from .tokens import token_detect
    if native or token_detect(raw): return c.child(raw,label)
    # Decode nested JSON (including Base64-encoded Tailscale state values) safely.
    if t.startswith(('{','[')):
        try: return walk(json.loads(t),c,label)
        except ValueError: pass
    # State stores sometimes encode whole JSON profiles under opaque identifiers.
    if len(t)>=16 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}',t) and len(t)%4==0:
        try:
            nested=base64.b64decode(t,validate=True)
            if text(nested).startswith(('{','[')): return walk(json.loads(nested),c,label)
        except ValueError: pass
    if not (required or INTERESTING.search(label)): return []
    if role=='seed' and re.search(r'totp|hotp|otp_secret',label,re.I):
        try:
            v=re.sub(r'\s','',t).upper(); decoded=base64.b32decode(v+'='*((-len(v))%8),casefold=True)
            return [c.material(decoded,'Embedded OTP secret','seed','OTP seed (hash/mode unspecified)',label)]
        except Exception: return [c.status('OTP secret','Invalid Base32 OTP secret','invalid','seed')]
    encoding='text'; decoded=raw
    compact=re.sub(r'\s','',t)
    if decode_candidate and re.fullmatch(r'(?:0x)?[0-9a-fA-F]+',compact) and len(compact.removeprefix('0x'))%2==0:
        decoded=bytes.fromhex(compact.removeprefix('0x')); encoding='HEX'
    elif decode_candidate and len(compact)>=8 and len(compact)%4==0 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}',compact):
        try:
            decoded=base64.b64decode(compact,validate=True); encoding='Base64'
        except ValueError: pass
    if encoding!='text':
        inner=text(decoded)
        if PEM.search(decoded) or is_der(decoded) or inner.startswith(('privkey:','nodekey:','mkey:','discokey:','otpauth://','PuTTY-User-Key-File-')):
            return c.child(decoded,label)
        if inner.startswith(('{','[')):
            try: return walk(json.loads(inner),c,label)
            except ValueError: pass
    r=c.material(decoded,'Embedded '+encoding,role,label=label,status='candidate')
    r.properties['classification']='Field-name hint only; no algorithm inferred from length'
    if role in ('private_key','public_key'):
        r.properties['status']='unsupported'
        r.findings.append(('INCONCLUSIVE','Opaque key bytes; algorithm-specific parsing is unavailable'))
    if role=='hash': r.findings.append(('INFO','Digest candidate; not treated as an encryption key'))
    return [r]

def walk(obj,c,path='',depth=0,seen=None):
    if seen is None: seen=set()
    if depth>12 or c.budget[0]<=0: return [c.status('Structured container','Nesting/item limit reached','limited')]
    if isinstance(obj,(dict,list)):
        if id(obj) in seen: return []
        seen.add(id(obj))
    if isinstance(obj,dict):
        if 'kty' in obj or isinstance(obj.get('keys'),list) and (not obj['keys'] or any(isinstance(v,dict) and 'kty' in v for v in obj['keys'])): return c.child(json.dumps(obj).encode(),path or 'jwk')
        if obj.get('kind')=='Secret' and ('data' in obj or 'stringData' in obj):
            result=[]
            for field,encoded in (('data',True),('stringData',False)):
                values=obj.get(field,{})
                if not isinstance(values,dict): continue
                for i,(name,value) in enumerate(values.items()):
                    if len(result)>=512: break
                    try:
                        blob=base64.b64decode(value,validate=True) if encoded else value.encode()
                        children=extract(blob,c,f'{path}.{field}.{name}',required=True,decode_candidate=False)
                        for r in children: r.properties['container']='Kubernetes Secret'
                        result.extend(children)
                    except (ValueError,TypeError,AttributeError): result.append(c.status('Kubernetes Secret','Invalid Secret entry encoding','invalid'))
            return result
        result=[]
        for i,(key,value) in enumerate(obj.items()):
            if i>=4096 or len(result)>=512: result.append(c.status('Structured container','Field/item limit reached','limited')); break
            label=f'{path}.{str(key)[:80]}' if path else str(key)[:80]
            if isinstance(value,(dict,list)): result.extend(walk(value,c,label,depth+1,seen))
            else: result.extend(extract(value,c,label))
        return result
    if isinstance(obj,list):
        result=[]
        for i,value in enumerate(obj[:512]):
            if len(result)>=512: break
            result.extend(walk(value,c,f'{path}[{i}]',depth+1,seen))
        return result
    return extract(obj,c,path)

def parse(data,c):
    t=text(data)
    if t.startswith(('{','[')):
        try: return walk(json.loads(t),c)
        except json.JSONDecodeError: pass
    # TOML and INI are attempted without interpolation or environment substitution.
    try:
        obj=tomllib.loads(t)
        if obj: return walk(obj,c)
    except tomllib.TOMLDecodeError: pass
    if re.search(r'^\s*\[[^\]]+\]\s*$',t,re.M):
        ini=configparser.ConfigParser(interpolation=None,strict=False); ini.optionxform=str
        try:
            ini.read_string(t)
            return walk({section:dict(ini[section]) for section in ini.sections()},c)
        except configparser.Error: pass
    # ENV: quoted multiline values, escaped PEM newlines; never run shell syntax.
    env=re.compile(r'^(?:export\s+)?([A-Za-z_][\w.-]*)\s*=\s*("(?:\\.|[^"\\])*"|\'(?:[^\']*)\'|[^\n]*)',re.M)
    entries={}
    for m in env.finditer(t):
        key,value=m.groups(); value=value.strip()
        if len(value)>=2 and value[0]==value[-1] and value[0] in ('"',"'"):
            if value[0]=='"':
                try: value=json.loads(value)
                except ValueError: value=value[1:-1].replace('\\n','\n')
            else: value=value[1:-1]
        else: value=value.split(' #',1)[0].strip()
        entries[key]=value
    if entries: return walk(entries,c)
    try:
        result=[]
        for i,obj in enumerate(yaml.load_all(t,Loader=RestrictedYAML)):
            if i>=32: result.append(c.status('YAML','Document limit reached','limited')); break
            result.extend(walk(obj,c))
        return result
    except (yaml.YAMLError,ValueError,RecursionError): return [c.status('YAML','Malformed, excessively nested, tagged or aliased YAML is unsupported','invalid')]

def detect(data):
    t=text(data)
    if t.startswith('-----BEGIN'): return False
    if re.fullmatch(r'[A-Za-z0-9+/]+={0,2}',t): return False
    first=next((line.strip() for line in t.splitlines() if line.strip() and not line.lstrip().startswith(('#',';'))),'')
    if SSH.search(first) and first.startswith(('command=','from=','environment=','permitopen=','restrict,','no-pty,','no-port-forwarding,')): return False
    if re.match(r'^(?:\[(?:Interface|Peer)\]|(?:secrets|connections|authorities)\s*\{|config setup|conn |include |client\b|dev |remote |<(?:key|cert|ca|tls-|secret)|-----BEGIN)',first): return False
    return bool(t) and (t.startswith(('{','[')) or bool(re.search(r'^(?:export\s+)?[\w.\'"-]+\s*[:=]\s*[^\s=]',t,re.M)) or t.startswith('---'))

def register(registry): registry.register('Structured configuration',detect,parse,108)
