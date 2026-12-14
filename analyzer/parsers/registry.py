"""Content-based parsers. No parser has filesystem or network resolution privileges."""
from dataclasses import dataclass, field
from typing import Callable
from ..core import Record, PasswordRequired, raw_record
from cryptography.exceptions import UnsupportedAlgorithm

MAX_BYTES=16*1024*1024
MAX_ITEMS=512
MAX_DEPTH=12


@dataclass
class Context:
    registry: 'Registry'
    name: str
    password: bytes | None = None
    depth: int = 0
    budget: list = field(default_factory=lambda:[MAX_ITEMS,MAX_BYTES*4])

    def child(self,data,label,**kwargs):
        name=self.name+':'+str(label)[:80]
        return self.registry.parse(data,name,self.password,_depth=self.depth+1,_budget=self.budget,**kwargs)

    def status(self,fmt,message,status='unsupported',role='other_secret'):
        return Record(self.name,fmt,bytearray(),{'role':role,'status':status},findings=[('INCONCLUSIVE',message)])

    def material(self,data,fmt,role='other_secret',algorithm=None,label=None,status='parsed'):
        r=raw_record(data,self.name+(':'+str(label)[:80] if label is not None else ''),fmt)
        r.properties.update(role=role,status=status)
        if role!='symmetric_key': r.findings=[f for f in r.findings if not f[1].startswith('Raw length')]
        if algorithm: r.properties['algorithm']=algorithm
        return r


@dataclass
class Parser:
    name: str
    detect: Callable
    parse: Callable
    priority: int


class Registry:
    def __init__(self): self.parsers=[]

    def register(self,name,detect,parse,priority=50):
        if any(p.name==name for p in self.parsers): raise ValueError('Duplicate parser registration')
        self.parsers.append(Parser(name,detect,parse,priority))
        self.parsers.sort(key=lambda p:-p.priority)

    def parse(self,data,name='memory',password=None,force_raw=False,_depth=0,_budget=None):
        if not data: raise ValueError('Empty file')
        if len(data)>MAX_BYTES: raise ValueError('Input size limit exceeded')
        budget=_budget if _budget is not None else [MAX_ITEMS,MAX_BYTES*4]
        c=Context(self,name,password.encode() if isinstance(password,str) else password,_depth,budget)
        if _depth>MAX_DEPTH or budget[0]<=0 or budget[1]<len(data):
            return [c.status('Parser limit','Container depth, expansion or item limit reached','limited')]
        budget[1]-=len(data)
        if force_raw: records=[c.material(data,'Binary raw (explicit)',status='unclassified')]
        else:
            records=None
            for parser in self.parsers:
                if parser.detect(data):
                    try: records=parser.parse(data,c)
                    except PasswordRequired:
                        if not _depth: raise
                        records=[c.status(parser.name,'Encrypted embedded object; import this object separately to supply its password','encrypted')]
                    except RecursionError:
                        records=[c.status(parser.name,'Excessive container nesting','limited')]
                    except UnsupportedAlgorithm:
                        records=[c.status(parser.name,'Recognized format; cryptographic algorithm is unsupported')]
                    except (ValueError,TypeError,KeyError,IndexError,OverflowError):
                        if not _depth: raise ValueError('Malformed or invalid '+parser.name+' input') from None
                        records=[c.status(parser.name,'Malformed embedded object; validation failed','invalid')]
                    if records is not None:
                        for r in records: r.properties.setdefault('parser',parser.name)
                        break
            if records is None: records=[c.material(data,'Binary raw',status='unclassified')]
        if not records: records=[c.status('Container','No recognized key material in container','no_material')]
        if len(records)>MAX_ITEMS:
            for r in records[MAX_ITEMS:]: r.wipe()
            records=records[:MAX_ITEMS-1]+[c.status('Parser limit','Output item limit reached','limited')]
        budget[0]-=len(records)
        return records
