"""Drop a trusted module with register(registry) here to add formats."""
from importlib import import_module
from pkgutil import iter_modules
from .registry import Registry

_registry=None

def get_registry():
    global _registry
    if _registry is None:
        registry=Registry()
        for module in sorted(iter_modules(__path__),key=lambda m:m.name):
            if module.name.startswith('_') or module.name=='registry': continue
            plugin=import_module(f'{__name__}.{module.name}')
            register=getattr(plugin,'register',None)
            if register: register(registry)
        _registry=registry
    return _registry
