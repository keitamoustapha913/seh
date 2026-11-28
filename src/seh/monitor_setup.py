"""Isolated preparation of files that will subsequently be monitored.

A close-on-exec flag does not prevent another thread's fork from temporarily
inheriting an open writable descriptor. Inotify may report that descriptor's
last close after the creator has installed a watch. The trusted, single-threaded
materializer below never spawns children and the supervising caller never opens
these files for writing. Wait for materializer exit *before* installing watches.
This is an initialization boundary, not sandboxing or hostile-writer exclusion.
"""
import os
from pathlib import Path
import stat
import subprocess
import sys

from .contracts import ContractError, encode

MAX_FILES = 65  # maximum reviewed project + scenario target
MAX_BYTES = 520_000
SETUP_SECONDS = 15
PROFILE = 'isolated-single-writer-before-monitor-v1'

# Keep the helper isolated from user site packages, project code and environment
# configuration. This code is fixed by the installed application, not the agent.
_HELPER = r'''
import json, os, sys
raw_input = sys.stdin.buffer.read(1100001)
if len(raw_input) > 1100000:
    raise ValueError('materialization input limit')
rows = json.loads(raw_input)
if type(rows) is not list or not 1 <= len(rows) <= 65:
    raise ValueError('invalid materialization inventory')
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
rootfd = os.open('.', flags)
try:
    total = 0
    for name, raw, mode in rows:
        parts = name.split('/')
        if any(p in ('', '.', '..') or '\x00' in p for p in parts) or len(parts) > 8:
            raise ValueError('invalid materialization path')
        data = bytes.fromhex(raw)
        total += len(data)
        if total > 520000 or (mode is not None and (type(mode) is not int or not 0 <= mode <= 0o777)):
            raise ValueError('invalid materialization size or mode')
        parent = os.dup(rootfd)
        try:
            for part in parts[:-1]:
                created = False
                try:
                    os.mkdir(part, 0o700, dir_fd=parent)
                    created = True
                except FileExistsError: pass
                child = os.open(part, flags, dir_fd=parent)
                if created:
                    os.fchmod(child, 0o700)
                os.close(parent)
                parent = child
            fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o666, dir_fd=parent)
            with os.fdopen(fd, 'wb') as out:
                out.write(data)
                if mode is not None:
                    os.fchmod(out.fileno(), mode)
        finally:
            os.close(parent)
finally:
    os.close(rootfd)
'''


def materialize(root, files):
    """Create exact new files in a private directory, with no caller writer FD.

    files maps relative path -> (bytes, exact permission mode or None for umask).
    A failed helper prevents candidate launch. On a client crash the helper can
    finish only this bounded preparation; no receipt is invented for it.
    """
    root = Path(root)
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ContractError('Unsafe verification materialization root')
    root = root.resolve(strict=True)
    if type(files) is not dict or not 1 <= len(files) <= MAX_FILES:
        raise ContractError('Unsupported verification materialization inventory')
    rows = []
    total = 0
    if any(type(name) is not str for name in files):
        raise ContractError('Unsafe verification materialization path')
    for name, pair in sorted(files.items()):
        if type(name) is not str or any(p in ('', '.', '..') or '\0' in p for p in name.split('/')) or len(name.split('/')) > 8:
            raise ContractError('Unsafe verification materialization path')
        raw, mode = pair
        if type(raw) is not bytes or (mode is not None and (type(mode) is not int or not 0 <= mode <= 0o777)):
            raise ContractError('Invalid verification materialization bytes or mode')
        total += len(raw)
        if total > MAX_BYTES:
            raise ContractError('Verification materialization byte budget exceeded')
        rows.append([name, raw.hex(), mode])
    payload = encode(rows)
    if len(payload) > 1_100_000:
        raise ContractError('Verification materialization transport budget exceeded')
    try:
        proc = subprocess.run([sys.executable, '-I', '-S', '-c', _HELPER], cwd=root,
            env={'PATH': os.defpath, 'LANG': 'C.UTF-8'}, input=payload,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
            timeout=SETUP_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ContractError('Verification materializer did not complete; no candidate released') from exc
    if proc.returncode != 0:
        raise ContractError('Verification materialization failed; no candidate released')
    # subprocess.run has reaped the single writer. Verify the prepared bytes in
    # the caller with read-only descriptors; never flush or discard watch events.
    for name, raw, mode in rows:
        path = root / name
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as f:
            before = os.fstat(f.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size != len(raw)//2:
                raise ContractError('Verification materialization identity mismatch')
            data = f.read(before.st_size + 1)
            after = os.fstat(f.fileno())
        identity = lambda st: (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if identity(before) != identity(after) or identity(after) != identity(path.lstat()) or data.hex() != raw or (mode is not None and stat.S_IMODE(after.st_mode) != mode):
            raise ContractError('Verification materialization changed before monitor initialization')
    return {'profile': PROFILE, 'writer_exit_code': 0, 'writer_reaped_before_monitor': True, 'file_count': len(rows)}
