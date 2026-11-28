"""Bounded nested UTF-8 project observations, never containment or semantic proof."""
import ast
import os
import stat
from .contracts import ContractError


def _identity(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def capture(root, *, git=False, ignored=()):
    from .implementation_batch import MAX_FILES,MAX_BYTES,NAME
    from .project_review import checked_snapshot
    files={};modes={};total=0;directories=0
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    def bounded_names(fd):
        names=[]
        with os.scandir(fd) as entries:
            for entry in entries:
                names.append(entry.name)
                if len(names)>MAX_FILES*8+4:raise ContractError('Directory entry budget exceeded')
        return sorted(names)
    def walk(fd,prefix,depth):
        nonlocal total,directories
        if depth>7:raise ContractError('Directory depth exceeds budget')
        before=os.fstat(fd);names=bounded_names(fd);count=len(files)
        for name in names:
            if not prefix and name in ignored:continue
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if git and not prefix and name=='.git':
                if not stat.S_ISDIR(st.st_mode):raise ContractError('Git directory changed type')
                continue
            path=prefix+name
            if not NAME.fullmatch(name) or name.casefold()=='__pycache__' or (not prefix and name.casefold() in ('home','tmp')):raise ContractError('Unsupported directory or file name')
            if stat.S_ISDIR(st.st_mode):
                if stat.S_IMODE(st.st_mode) not in (0o700,0o755):raise ContractError(f'Unsupported directory mode: {path} ({stat.S_IMODE(st.st_mode):04o}; expected 0700 or 0755)')
                directories+=1
                if directories>MAX_FILES*7:raise ContractError('Directory budget exceeded')
                sub=os.open(name,flags,dir_fd=fd)
                try:
                    if _identity(os.fstat(sub))!=_identity(st):raise ContractError('Directory changed during capture')
                    walk(sub,path+'/',depth+1)
                    if _identity(os.fstat(sub))!=_identity(os.stat(name,dir_fd=fd,follow_symlinks=False)):raise ContractError('Directory changed during capture')
                finally:os.close(sub)
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>MAX_BYTES-total or len(files)>=MAX_FILES:raise ContractError('Unsupported file type, link or size: '+path)
            if stat.S_IMODE(st.st_mode) not in (0o600,0o644):raise ContractError(f'Unsupported file mode: {path} ({stat.S_IMODE(st.st_mode):04o}; expected 0600 or 0644)')
            with os.fdopen(os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd),'rb') as f:
                a=os.fstat(f.fileno());raw=f.read(MAX_BYTES-total+1);b=os.fstat(f.fileno())
            if _identity(st)!=_identity(a) or _identity(a)!=_identity(b) or _identity(b)!=_identity(os.stat(name,dir_fd=fd,follow_symlinks=False)) or len(raw)!=a.st_size:raise ContractError('File changed during capture')
            files[path]=raw;modes[path]=stat.S_IMODE(st.st_mode);total+=len(raw)
        if prefix and len(files)==count:raise ContractError('Empty directory cannot be represented by file snapshot')
        if _identity(before)!=_identity(os.fstat(fd)) or names!=bounded_names(fd):raise ContractError('Directory changed during capture')
    fd=os.open(root,flags)
    try:
        walk(fd,'',0)
        if _identity(os.fstat(fd))!=_identity(os.stat(root,follow_symlinks=False)):raise ContractError('Root changed during capture')
    finally:os.close(fd)
    return checked_snapshot(files,nested=True),modes


def validate_inspection(rule,possible):
    if type(rule) is not dict or set(rule)!={'kind','module','caller','function'} or rule['kind']!='module_function_call':raise ContractError('Unsupported static inspection predicate')
    m,c,f=rule['module'],rule['caller'],rule['function']
    if not all(type(x) is str for x in (m,c,f)) or m==c or m not in possible or c not in possible or not m.endswith('.py') or not c.endswith('.py') or not f.isidentifier() or len(f)>100:raise ContractError('Invalid module-function inspection subject')
    if not all(x.isidentifier() for x in m[:-3].split('/')):raise ContractError('Module import path must use Python identifiers')


def inspect_rule(rule,files):
    """Finite AST predicate: top-level definition, direct import and call, no
    duplicate definition in caller. Does not establish execution or exclusivity."""
    try:
        m,c,f=rule['module'],rule['caller'],rule['function']
        mt=ast.parse(bytes.fromhex(files[m]).decode());ct=ast.parse(bytes.fromhex(files[c]).decode())
        defs=[x for x in mt.body if isinstance(x,(ast.FunctionDef,ast.AsyncFunctionDef)) and x.name==f]
        imports=[x for x in ct.body if isinstance(x,ast.ImportFrom) and x.level==0 and x.module==m[:-3].replace('/','.') and any(a.name==f and a.asname in (None,f) for a in x.names)]
        calls=[x for x in ast.walk(ct) if isinstance(x,ast.Call) and isinstance(x.func,ast.Name) and x.func.id==f]
        duplicates=[x for x in ast.walk(ct) if isinstance(x,(ast.FunctionDef,ast.AsyncFunctionDef)) and x.name==f]
        return 'SUPPORTED' if len(defs)==1 and imports and calls and not duplicates else 'CONTRADICTED'
    except (KeyError,ValueError,SyntaxError,RecursionError):return 'INCONCLUSIVE'
