"""Explicit, one-hop reference resolution. Parsing never calls this module."""
import os
from pathlib import Path

def local_path(path):
    path=Path(path).absolute()
    if str(path).startswith(('\\\\','//')): raise ValueError('Network paths are disabled')
    if os.name=='nt':
        import ctypes
        if ctypes.windll.kernel32.GetDriveTypeW(str(path.anchor))==4: raise ValueError('Network paths are disabled')
    # Inspect ancestors from the volume down so a junction cannot redirect a later stat to a network share.
    for ancestor in reversed([path]+list(path.parents)):
        if ancestor.is_symlink() or ancestor.is_junction(): raise ValueError('Linked paths are disabled')
    return path

def resolve_references(records,approve,load):
    """approve(path, purpose) must return True for each individual local file."""
    outcomes=[]; visited=set()
    for record in records:
        for ref in record.references:
            target=ref['path']
            if not record.source_path or any(ch in target for ch in ('*','?','\x00')) or '://' in target or '$' in target or target.startswith('%'):
                outcomes.append('unsupported_reference'); continue
            path=Path(target)
            if not path.is_absolute(): path=Path(record.source_path).parent/path
            # No stat/read/resolve before approval. The displayed candidate is exactly the one passed to load.
            if not approve(str(path),ref['purpose']): outcomes.append('denied'); continue
            try:
                path=local_path(path)
                if path in visited: continue
                if any(parent.is_symlink() or parent.is_junction() for parent in [path]+list(path.parents)):
                    outcomes.append('blocked_link'); continue
                visited.add(path); load([str(path)]); outcomes.append('loaded')
            except (OSError,ValueError): outcomes.append('blocked_or_unreadable')
    return outcomes
