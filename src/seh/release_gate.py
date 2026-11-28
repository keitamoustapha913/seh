"""Cooperative fresh-only activation and withdrawal for the stable release.

This module is a local protocol guard, not a host security boundary. The
designated registry is private to one rehearsal installation and is protected
against ordinary copying, stale approvals, accidental replacement, and process
interruption. It does not defend against a hostile process running as the same
OS user or direct use of the inner Store API.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import tempfile
import time
from uuid import uuid4
import copy

from .contracts import ContractError
from .store import Store, runtime_payload_identity
from . import admission


SCHEMA = 1
MAX_EFFECT_BYTES = 1_000_000
_HASH_LENGTH = 64


def _fail(message):
    raise ContractError(message)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _valid_sha(value):
    return isinstance(value, str) and len(value) == _HASH_LENGTH and all(c in '0123456789abcdef' for c in value)


def _registry_path(registry):
    path = Path(registry).absolute()
    if path != path.resolve(strict=False):
        _fail('Deployment registry path must be canonical')
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        _fail('Deployment registry must be a real directory')
    return path


def _canonical_registry(registry):
    path = _registry_path(registry)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.parent.is_symlink():
        _fail('Deployment registry parent must not be a symbolic link')
    path.mkdir(mode=0o700, exist_ok=True)
    if path.is_symlink() or path.resolve(strict=True) != path:
        _fail('Deployment registry path is not canonical')
    st = path.stat()
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        _fail('Deployment registry must be private to the current local account')
    return path


def _lock(path):
    fd = os.open(path / '.gate.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid():
        os.close(fd)
        _fail('Deployment registry lock identity is invalid')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        raise ContractError('Another deployment action is active; retry after it finishes') from exc
    return fd


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_json(path, record):
    raw = json.dumps(record, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode() + b'\n'
    fd, name = tempfile.mkstemp(prefix='.gate-', dir=path.parent)
    temp = Path(name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb', closefd=True) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        _sync_dir(path.parent)
    except BaseException:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass
        raise


def _read(path):
    state_path = path / 'registry.json'
    if not state_path.exists():
        stores = path.parent / (path.name + '.stores')
        unknown_entries = [p for p in path.iterdir() if p.name != '.gate.lock']
        if unknown_entries or stores.exists():
            _fail('Deployment registry record is missing beside prior or partial authority data; HOLD')
        st = path.stat()
        return {
            'schema': SCHEMA,
            'registry_path': str(path),
            'registry_key': [st.st_dev, st.st_ino],
            'uid': os.geteuid(),
            'state': 'EMPTY',
            'pending': None,
            'current': None,
            'effect': None,
            'operation': None,
            'history': [],
            'hold': None,
        }
    try:
        st = state_path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid():
            _fail('Deployment registry record identity is invalid')
        record = json.loads(state_path.read_text(encoding='utf-8'))
    except (OSError, ValueError, TypeError) as exc:
        raise ContractError('Deployment registry record is incomplete or unreadable; HOLD') from exc
    st = path.stat()
    if (record.get('schema') != SCHEMA or record.get('uid') != os.geteuid()
            or record.get('registry_path') != str(path)
            or record.get('registry_key') != [st.st_dev, st.st_ino]):
        _fail('Deployment registry is copied, moved, replaced, or incompatible; HOLD')
    return record


def _save(path, record):
    _atomic_json(path / 'registry.json', record)


def _installation(installation, registry):
    if not isinstance(installation, dict):
        _fail('Exact checked installation evidence is required')
    required = {'runtime', 'installation_id', 'manifest_sha256', 'environment_sha256', 'registry_path'}
    if not required <= set(installation):
        _fail('Exact checked installation evidence is incomplete')
    canonical_registry = _registry_path(registry)
    if installation['registry_path'] != str(canonical_registry):
        _fail('Requested deployment registry does not match the approved installation profile')
    if installation['runtime'] != runtime_payload_identity():
        _fail('Installed runtime payload changed since measurement; HOLD')
    if not all(isinstance(installation[k], str) and installation[k] for k in ('installation_id',)):
        _fail('Installation identity is invalid')
    for key in ('manifest_sha256', 'environment_sha256'):
        if not _valid_sha(installation[key]):
            _fail('Installation evidence hash is invalid')
    return {k: installation[k] for k in sorted(required)}


def challenge(reviewed):
    """Return the exact local consent text for a gate-generated review packet."""
    if not isinstance(reviewed, dict):
        _fail('A gate-generated review packet is required')
    if reviewed.get('kind') == 'activation' and reviewed.get('deployment_id'):
        return 'ACTIVATE ' + reviewed['deployment_id']
    if reviewed.get('kind') == 'withdrawal' and reviewed.get('withdrawal_id'):
        return 'WITHDRAW ' + reviewed['withdrawal_id']
    if reviewed.get('kind') == 'known_file_effect' and reviewed.get('effect_id') and _valid_sha(reviewed.get('sha256')):
        return 'PUBLISH ' + reviewed['effect_id'] + ' ' + reviewed['sha256']
    _fail('Review packet has no recognized consent challenge')


def _validate_current(path, record, installation):
    exact = _installation(installation, path)
    current = record.get('current')
    if record.get('state') != 'ACTIVE' or not isinstance(current, dict):
        _fail('No active deployment authority; execution blocked')
    if current.get('installation') != exact:
        _fail('Deployment approval does not match the checked installation; HOLD')
    if record.get('hold'):
        _fail('Deployment is on HOLD; no new dispatch')
    return current


def _published_effect_matches(effect):
    if not isinstance(effect, dict) or effect.get('state') != 'PUBLISHED':
        return False
    packet = effect.get('packet')
    if (not isinstance(packet, dict) or not _valid_sha(packet.get('sha256'))
            or not isinstance(packet.get('size'), int) or not 0 < packet['size'] <= MAX_EFFECT_BYTES):
        return False
    target = Path(packet.get('output_path', ''))
    try:
        parent = target.parent
        parent_st = parent.stat()
        if (parent.is_symlink() or parent.resolve(strict=True) != parent
                or [parent_st.st_dev, parent_st.st_ino] != packet.get('output_parent_key')):
            return False
        st = target.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != packet['size']:
            return False
        if [st.st_dev, st.st_ino] != effect.get('file_key'):
            return False
        return _digest(target.read_bytes()) == packet['sha256']
    except OSError:
        return False


def _output_parent_matches(current):
    path = Path(current['output_path']).parent
    try:
        st = path.stat()
        return (not path.is_symlink() and path.resolve(strict=True) == path
                and [st.st_dev, st.st_ino] == current['output_parent_key'])
    except OSError:
        return False


def _output_exists(current):
    path = Path(current['output_path'])
    return path.exists() or path.is_symlink()


def _verify_store(current, *, checkpoint=False):
    path = Path(current['store_path'])
    try:
        parent = path.parent
        parent_st = parent.stat()
        if (parent.is_symlink() or parent.resolve(strict=True) != parent
                or [parent_st.st_dev, parent_st.st_ino] != current['store_parent_key']):
            _fail('Active authority store directory changed; HOLD')
        st = path.lstat()
    except OSError as exc:
        raise ContractError('Active authority store is missing; HOLD') from exc
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or [st.st_dev, st.st_ino] != current['store_key']:
        _fail('Active authority store was replaced, moved, or aliased; HOLD')
    store = Store(path) if checkpoint else Store.open_readonly(path)
    try:
        if (store.epoch != current['epoch'] or not store.is_bound_origin
                or store._runtime_binding.get('runtime') != current['installation']['runtime']):
            _fail('Active authority store runtime or epoch changed; HOLD')
        blockers = admission.active(store)
        if blockers:
            _fail('Active or uncertain inner operation blocks this transition; HOLD')
        if checkpoint:
            checkpoint_result = store.db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
            if checkpoint_result[0] != 0:
                _fail('SQLite state has an uncheckpointed reader or writer; HOLD')
    finally:
        store.close()


def _closed_store_sha256(current):
    _verify_store(current, checkpoint=True)
    path = Path(current['store_path'])
    for suffix in ('-wal', '-shm'):
        sidecar = Path(str(path) + suffix)
        if sidecar.exists() or sidecar.is_symlink():
            _fail('SQLite store did not close cleanly; sidecars remain; HOLD')
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        _fail('Closed SQLite state is not a unique regular file; HOLD')
    return _digest(path.read_bytes())


def prepare_activation(registry, installation, workload_sha256, output_path):
    exact_installation = _installation(installation, registry)
    path = _canonical_registry(registry)
    if not _valid_sha(workload_sha256):
        _fail('Reviewed workload hash is invalid')
    output = Path(output_path).absolute()
    if not output.parent.exists() or output.parent.is_symlink() or output.parent.resolve(strict=True) != output.parent:
        _fail('Reviewed output directory must already exist at a canonical path')
    if output.exists() or output.is_symlink():
        _fail('Reviewed output path must be new and empty')
    output_parent_stat = output.parent.stat()
    fd = _lock(path)
    try:
        record = _read(path)
        existing = record.get('pending')
        if (record.get('state') in ('EMPTY', 'RETIRED') and isinstance(existing, dict)
                and existing.get('kind') == 'activation' and existing.get('state') == 'PREPARED'):
            prior_packet = existing.get('packet', {})
            same_request = (
                prior_packet.get('installation') == exact_installation
                and prior_packet.get('workload_sha256') == workload_sha256
                and prior_packet.get('output_path') == str(output)
            )
            output_parent = output.parent
            output_parent_stat = output_parent.stat()
            stores = Path(prior_packet.get('store_path', '')).parent
            try:
                stores_stat = stores.stat()
                store_parent_matches = (
                    not stores.is_symlink() and stores.resolve(strict=True) == stores
                    and [stores_stat.st_dev, stores_stat.st_ino] == prior_packet.get('store_parent_key')
                )
            except OSError:
                store_parent_matches = False
            output_matches = (
                not output_parent.is_symlink() and output_parent.resolve(strict=True) == output_parent
                and [output_parent_stat.st_dev, output_parent_stat.st_ino] == prior_packet.get('output_parent_key')
                and not output.exists() and not output.is_symlink()
            )
            store_path = Path(prior_packet.get('store_path', ''))
            if same_request and output_matches and store_parent_matches and not store_path.exists() and not store_path.is_symlink() and not record.get('hold'):
                return prior_packet
            record['hold'] = 'prepared_activation_identity_changed'
            _save(path, record)
            _fail('Prepared activation changed before consent; HOLD')
        if record.get('state') not in ('EMPTY', 'RETIRED') or existing or record.get('hold'):
            _fail('Existing or unresolved deployment state blocks fresh activation')
        if any(old.get('output_path') == str(output) for old in record.get('history', [])):
            _fail('Reviewed output path was already used by an earlier authority')
        stores = path.parent / (path.name + '.stores')
        if stores.exists() and (stores.is_symlink() or not stores.is_dir()):
            _fail('Private store archive path is invalid')
        stores.mkdir(mode=0o700, exist_ok=True)
        if stores.stat().st_uid != os.geteuid() or stat.S_IMODE(stores.stat().st_mode) & 0o077:
            _fail('Private store archive must be owned by the current local account')
        deployment_id = 'DEP-' + uuid4().hex
        epoch_dir = stores / deployment_id
        epoch_dir.mkdir(mode=0o700)
        if epoch_dir.stat().st_uid != os.geteuid() or stat.S_IMODE(epoch_dir.stat().st_mode) & 0o077:
            _fail('Private authority archive must be owned by the current local account')
        stores_stat = epoch_dir.stat()
        packet = {
            'kind': 'activation',
            'deployment_id': deployment_id,
            'installation': exact_installation,
            'workload_sha256': workload_sha256,
            'output_path': str(output),
            'output_parent_key': [output_parent_stat.st_dev, output_parent_stat.st_ino],
            'store_parent_key': [stores_stat.st_dev, stores_stat.st_ino],
            'store_path': str(epoch_dir / 'state.sqlite'),
            'registry_path': str(path),
        }
        record['pending'] = {'kind': 'activation', 'state': 'PREPARED', 'packet': packet}
        _save(path, record)
        return packet
    finally:
        os.close(fd)


def activate(registry, installation, reviewed, confirmation):
    exact_installation = _installation(installation, registry)
    path = _canonical_registry(registry)
    fd = _lock(path)
    try:
        record = _read(path)
        pending = record.get('pending')
        if (record.get('state') not in ('EMPTY', 'RETIRED') or not pending
                or pending.get('kind') != 'activation' or pending.get('state') != 'PREPARED'
                or pending.get('packet') != reviewed):
            _fail('Activation review is stale or does not match the pending deployment; HOLD')
        packet = pending['packet']
        if packet.get('installation') != exact_installation or confirmation != challenge(packet):
            _fail('Activation consent or installation identity does not match the reviewed packet')
        output = Path(packet['output_path'])
        output_parent = output.parent
        output_parent_stat = output_parent.stat()
        if (output_parent.is_symlink() or output_parent.resolve(strict=True) != output_parent
                or [output_parent_stat.st_dev, output_parent_stat.st_ino] != packet['output_parent_key']):
            _fail('Reviewed output directory changed after approval; HOLD')
        if output.exists() or output.is_symlink():
            _fail('Reviewed output path changed after approval; HOLD')
        store_path = Path(packet['store_path'])
        stores = store_path.parent
        stores_stat = stores.stat()
        if (stores.is_symlink() or stores.resolve(strict=True) != stores
                or [stores_stat.st_dev, stores_stat.st_ino] != packet['store_parent_key']):
            _fail('Reviewed private store directory changed; HOLD')
        if store_path.exists() or store_path.is_symlink():
            _fail('Fresh authority path already exists; HOLD')
        # Persist an activation intention before making a writable Store visible.
        record['state'] = 'ACTIVATING'
        pending['state'] = 'INTENT'
        record['hold'] = 'activation_interrupted_or_in_progress'
        _save(path, record)
        store = Store(store_path)
        try:
            if not store.is_bound_origin or store._runtime_binding.get('runtime') != exact_installation['runtime']:
                _fail('Fresh store runtime or origin does not match the reviewed installation')
            epoch = store.epoch
            key = [store.file_key[0], store.file_key[1]]
        finally:
            store.close()
        active_record = {
            'deployment_id': packet['deployment_id'],
            'installation': exact_installation,
            'workload_sha256': packet['workload_sha256'],
            'output_path': packet['output_path'],
            'output_parent_key': packet['output_parent_key'],
            'store_parent_key': packet['store_parent_key'],
            'store_path': packet['store_path'],
            'store_key': key,
            'epoch': epoch,
        }
        record['state'] = 'ACTIVE'
        record['current'] = active_record
        record['pending'] = None
        record['hold'] = None
        record['operation'] = None
        record['effect'] = None
        _save(path, record)
        return dict(active_record)
    finally:
        os.close(fd)


class ActiveSession:
    def __init__(self, registry, record, store, lock_fd, current):
        self.registry = registry
        self.record = record
        self.store = store
        self._lock_fd = lock_fd
        self._current = current
        self._closed = False

    def _reload(self):
        state = _read(self.registry)
        current = _validate_current(self.registry, state, self._current['installation'])
        if current != self._current:
            _fail('Current deployment identity changed; execution blocked')
        return state

    def begin_operation(self, operation_id, reviewed_subject_sha256, approval_packet_sha256=None):
        if not isinstance(operation_id, str) or not operation_id or not _valid_sha(reviewed_subject_sha256):
            _fail('Reviewed operation identity is invalid')
        if approval_packet_sha256 is not None and not _valid_sha(approval_packet_sha256):
            _fail('Outer reviewed operation approval hash is invalid')
        record = self._reload()
        if reviewed_subject_sha256 != self._current['workload_sha256']:
            _fail('Operation does not match the activated workload review')
        if record.get('operation') or record.get('effect'):
            _fail('Another operation or effect is unresolved; dispatch blocked')
        admission.assert_idle(self.store)
        record['operation'] = {
            'id': operation_id,
            'subject_sha256': reviewed_subject_sha256,
            'approval_packet_sha256': approval_packet_sha256,
            'state': 'RUNNING',
        }
        _save(self.registry, record)

    def mark_implementation_dispatch(self):
        record = self._reload()
        operation = record.get('operation')
        if not operation or operation.get('state') != 'RUNNING' or record.get('effect'):
            _fail('A reviewed running operation with no outward effect is required before dispatch')
        if operation.get('dispatch_marker'):
            _fail('Implementation dispatch was already marked; automatic replay is blocked')
        approval_hash = operation.get('approval_packet_sha256')
        if not _valid_sha(approval_hash):
            _fail('Exact outer operation approval is required before implementation dispatch')
        operation['dispatch_marker'] = {
            'state': 'DISPATCH_INTENT',
            'approval_packet_sha256': approval_hash,
            'marked_at_ns': time.time_ns(),
        }
        _save(self.registry, record)

    def cancel_before_dispatch(self):
        record = self._reload()
        operation = record.get('operation')
        if (not operation or operation.get('state') != 'RUNNING'
                or operation.get('dispatch_marker') or record.get('effect')):
            return False
        try:
            _verify_store(self._current)
            admission.assert_idle(self.store)
        except ContractError:
            return False
        operation['state'] = 'CANCELLED_PRE_DISPATCH'
        operation['cancelled_at_ns'] = time.time_ns()
        _save(self.registry, record)
        return True

    def prepare_known_file_effect(self, payload):
        if not isinstance(payload, bytes) or not payload or len(payload) > MAX_EFFECT_BYTES:
            _fail('Known file effect must be non-empty reviewed bytes within the local size limit')
        record = self._reload()
        operation = record.get('operation')
        if not operation or operation.get('state') != 'RUNNING' or record.get('effect'):
            _fail('A single active reviewed operation is required for a file effect')
        if not operation.get('dispatch_marker'):
            _fail('Implementation dispatch intent must be durable before recording an outward effect')
        digest = _digest(payload)
        effect_id = 'EFF-' + uuid4().hex
        packet = {
            'kind': 'known_file_effect',
            'effect_id': effect_id,
            'deployment_id': self._current['deployment_id'],
            'operation_id': operation['id'],
            'output_path': self._current['output_path'],
            'output_parent_key': self._current['output_parent_key'],
            'sha256': digest,
            'size': len(payload),
        }
        record['effect'] = {'state': 'PREPARED', 'packet': packet}
        _save(self.registry, record)
        return packet

    def publish_known_file_effect(self, payload, reviewed, confirmation):
        if not isinstance(payload, bytes) or not payload:
            _fail('Exact reviewed output bytes are required')
        record = self._reload()
        effect = record.get('effect')
        if (not effect or effect.get('state') != 'PREPARED' or effect.get('packet') != reviewed
                or confirmation != challenge(reviewed) or _digest(payload) != reviewed.get('sha256')
                or len(payload) != reviewed.get('size')):
            _fail('Known effect review, consent, or exact bytes do not match; HOLD')
        if reviewed.get('deployment_id') != self._current['deployment_id']:
            _fail('Known effect belongs to another authority')
        target = Path(reviewed['output_path'])
        target_parent = target.parent
        target_parent_stat = target_parent.stat()
        if (target != Path(self._current['output_path'])
                or target_parent.is_symlink() or target_parent.resolve(strict=True) != target_parent
                or [target_parent_stat.st_dev, target_parent_stat.st_ino] != self._current['output_parent_key']
                or target.exists() or target.is_symlink()):
            _fail('Known effect target changed or already exists; HOLD')
        effect['state'] = 'PUBLISH_INTENT'
        _save(self.registry, record)
        temp_fd, temp_name = tempfile.mkstemp(prefix='.seh-effect-', dir=target.parent)
        temp = Path(temp_name)
        try:
            os.fchmod(temp_fd, 0o600)
            with os.fdopen(temp_fd, 'wb', closefd=True) as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(temp, target, follow_symlinks=False)
            temp.unlink()
            _sync_dir(target.parent)
        except BaseException:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass
            raise
        st = target.lstat()
        effect['state'] = 'PUBLISHED'
        effect['file_key'] = [st.st_dev, st.st_ino]
        record['effect'] = effect
        _save(self.registry, record)
        return {'effect_id': reviewed['effect_id'], 'path': str(target), 'sha256': reviewed['sha256'], 'size': len(payload)}

    def complete_operation(self):
        record = self._reload()
        operation = record.get('operation')
        if not operation or operation.get('state') != 'RUNNING':
            _fail('No active reviewed operation can be completed')
        if not operation.get('dispatch_marker'):
            _fail('Implementation dispatch intent must be durable before completion')
        if record.get('effect') and record['effect'].get('state') != 'PUBLISHED':
            _fail('Outward effect disposition is unresolved; operation remains on HOLD')
        operation['state'] = 'COMPLETE'
        _save(self.registry, record)

    def close(self):
        if self._closed:
            return
        try:
            self.store.close()
        finally:
            self._closed = True
            os.close(self._lock_fd)


@contextmanager
def open_active(registry, installation, workload_sha256):
    exact_installation = _installation(installation, registry)
    path = _canonical_registry(registry)
    if not _valid_sha(workload_sha256):
        _fail('Reviewed workload hash is invalid')
    fd = _lock(path)
    store = None
    try:
        record = _read(path)
        current = _validate_current(path, record, exact_installation)
        if current['workload_sha256'] != workload_sha256:
            _fail('Current authority does not approve this workload; separate activation required')
        if record.get('operation') and record['operation'].get('state') not in ('COMPLETE', 'CANCELLED_PRE_DISPATCH'):
            _fail('Prior operation has unresolved disposition; HOLD')
        if record.get('effect') and record['effect'].get('state') != 'PUBLISHED':
            _fail('Prior outward effect is unresolved; HOLD')
        if record.get('effect') and not _published_effect_matches(record['effect']):
            record['hold'] = 'known_effect_unresolved_or_changed'
            _save(path, record)
            _fail('Known outward effect changed or disappeared; HOLD')
        if (not record.get('effect') and
                (not _output_parent_matches(current) or _output_exists(current))):
            record['hold'] = 'unknown_outward_effect_at_fixed_path'
            _save(path, record)
            _fail('Unrecorded or moved outward effect at the fixed path; HOLD')
        _verify_store(current)
        store_path = Path(current['store_path'])
        store = Store(store_path)
        if store.epoch != current['epoch'] or not store.is_bound_origin:
            _fail('Active store origin or epoch does not match the registry; HOLD')
        admission.assert_idle(store)
        session = ActiveSession(path, record, store, fd, current)
        store = None
        fd = -1
        try:
            yield session
        finally:
            session.close()
    finally:
        if store is not None:
            store.close()
        if fd >= 0:
            os.close(fd)


def prepare_withdrawal(registry, installation):
    exact_installation = _installation(installation, registry)
    path = _canonical_registry(registry)
    fd = _lock(path)
    try:
        record = _read(path)
        pending = record.get('pending')
        if (record.get('state') == 'ACTIVE' and isinstance(record.get('current'), dict)
                and record['current'].get('installation') == exact_installation
                and isinstance(pending, dict) and pending.get('kind') == 'withdrawal'
                and pending.get('state') == 'PREPARED'
                and record.get('hold') == 'withdrawal_review_pending'):
            current = record['current']
            effect = record.get('effect')
            if record.get('operation') and record['operation'].get('state') not in ('COMPLETE', 'CANCELLED_PRE_DISPATCH'):
                _fail('Unresolved operation blocks withdrawal; HOLD')
            if effect and not _published_effect_matches(effect):
                record['hold'] = 'known_effect_changed_during_withdrawal_review'
                _save(path, record)
                _fail('Known effect changed after withdrawal review; HOLD')
            if not effect and (not _output_parent_matches(current) or _output_exists(current)):
                record['hold'] = 'unknown_outward_effect_at_fixed_path'
                _save(path, record)
                _fail('Unrecorded outward effect appeared after withdrawal review; HOLD')
            current_sha = _closed_store_sha256(current)
            packet = pending.get('packet', {})
            if (packet.get('store_sha256') == current_sha
                    and packet.get('store_key') == current.get('store_key')
                    and packet.get('store_parent_key') == current.get('store_parent_key')
                    and packet.get('epoch') == current.get('epoch')
                    and packet.get('effect_id') == (effect['packet']['effect_id'] if effect else None)
                    and packet.get('effect_sha256') == (effect['packet']['sha256'] if effect else None)
                    and packet.get('effect_file_key') == (effect.get('file_key') if effect else None)):
                return packet
            record['hold'] = 'prepared_withdrawal_identity_changed'
            _save(path, record)
            _fail('Prepared withdrawal identity changed before consent; HOLD')
        current = _validate_current(path, record, exact_installation)
        if record.get('operation') and record['operation'].get('state') not in ('COMPLETE', 'CANCELLED_PRE_DISPATCH'):
            _fail('Unresolved operation blocks withdrawal; HOLD')
        effect = record.get('effect')
        if effect:
            if not _published_effect_matches(effect):
                record['hold'] = 'known_effect_unresolved_or_changed'
                _save(path, record)
                _fail('Known effect changed after publication; HOLD')
        elif not _output_parent_matches(current) or _output_exists(current):
            record['hold'] = 'unknown_outward_effect_at_fixed_path'
            _save(path, record)
            _fail('Unrecorded or moved outward effect at the fixed path; HOLD')
        store_sha256 = _closed_store_sha256(current)
        withdrawal_id = 'WD-' + uuid4().hex
        packet = {
            'kind': 'withdrawal',
            'withdrawal_id': withdrawal_id,
            'deployment_id': current['deployment_id'],
            'store_path': current['store_path'],
            'store_key': current['store_key'],
            'store_parent_key': current['store_parent_key'],
            'epoch': current['epoch'],
            'store_sha256': store_sha256,
            'output_parent_key': current['output_parent_key'],
            'effect_id': effect['packet']['effect_id'] if effect else None,
            'effect_sha256': effect['packet']['sha256'] if effect else None,
            'effect_file_key': effect.get('file_key') if effect else None,
            'compensate_exact_file': bool(effect),
            'hold_start_monotonic_ns': time.monotonic_ns(),
        }
        record['hold'] = 'withdrawal_review_pending'
        record['pending'] = {'kind': 'withdrawal', 'state': 'PREPARED', 'packet': packet}
        _save(path, record)
        return packet
    finally:
        os.close(fd)


def withdraw(registry, installation, reviewed, confirmation):
    exact_installation = _installation(installation, registry)
    path = _canonical_registry(registry)
    fd = _lock(path)
    try:
        record = _read(path)
        current = record.get('current')
        pending = record.get('pending')
        if (record.get('state') != 'ACTIVE' or not current or current.get('installation') != exact_installation
                or not pending or pending.get('kind') != 'withdrawal'
                or pending.get('state') != 'PREPARED' or pending.get('packet') != reviewed
                or reviewed.get('deployment_id') != current.get('deployment_id')
                or confirmation != challenge(reviewed)):
            _fail('Withdrawal review is stale or does not match the active authority; HOLD')
        if (reviewed.get('store_key') != current.get('store_key')
                or reviewed.get('store_parent_key') != current.get('store_parent_key')
                or reviewed.get('epoch') != current.get('epoch')
                or reviewed.get('output_parent_key') != current.get('output_parent_key')):
            _fail('Reviewed withdrawal no longer binds the current store and output directory; HOLD')
        if _closed_store_sha256(current) != reviewed.get('store_sha256'):
            record['hold'] = 'store_bytes_changed_after_withdrawal_review'
            _save(path, record)
            _fail('Closed store bytes changed after withdrawal review; HOLD')
        effect = record.get('effect')
        if effect:
            if (reviewed.get('effect_id') != effect['packet'].get('effect_id')
                    or reviewed.get('effect_sha256') != effect['packet'].get('sha256')
                    or reviewed.get('effect_file_key') != effect.get('file_key')
                    or not _published_effect_matches(effect)):
                record['hold'] = 'known_effect_changed_during_withdrawal_review'
                _save(path, record)
                _fail('Reviewed outward effect changed after withdrawal review; HOLD')
        elif reviewed.get('effect_id') is not None or not _output_parent_matches(current) or _output_exists(current):
            record['hold'] = 'unknown_outward_effect_at_fixed_path'
            _save(path, record)
            _fail('Unknown outward effect appeared after withdrawal review; HOLD')
        prior_registry = {
            'schema': record.get('schema'),
            'registry_path': record.get('registry_path'),
            'registry_key': record.get('registry_key'),
            'uid': record.get('uid'),
            'state': record.get('state'),
            'current': copy.deepcopy(current),
            'operation': copy.deepcopy(record.get('operation')),
            'effect': copy.deepcopy(effect),
            'pending': copy.deepcopy(pending),
            'hold': record.get('hold'),
            'history_count': len(record.get('history', [])),
        }
        _verify_store(current)
        record['state'] = 'WITHDRAWING'
        pending['state'] = 'INTENT'
        record['hold'] = 'withdrawal_interrupted_or_in_progress'
        _save(path, record)
        compensated = False
        # Consent is complete. Reconcile the exact bytes and the same store a
        # second time immediately before compensation and retirement.
        if _closed_store_sha256(current) != reviewed['store_sha256']:
            _fail('Closed store bytes changed during withdrawal; HOLD')
        if effect:
            packet = effect['packet']
            target = Path(packet['output_path'])
            if not _published_effect_matches(effect):
                _fail('Known effect changed at withdrawal; it was not modified; HOLD')
            target.unlink()
            _sync_dir(target.parent)
            compensated = True
        elif not _output_parent_matches(current) or _output_exists(current):
            _fail('Unknown outward effect appeared during withdrawal; HOLD')
        store_path = Path(current['store_path'])
        if _closed_store_sha256(current) != reviewed['store_sha256']:
            _fail('Closed store bytes changed before retirement; HOLD')
        store_path.chmod(0o400)
        stores_dir = store_path.parent
        lock_path = Path(str(store_path) + '.init.lock')
        if lock_path.exists() and not lock_path.is_symlink():
            lock_path.chmod(0o400)
        stores_dir.chmod(0o500)
        store_fd = os.open(store_path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(store_fd)
        finally:
            os.close(store_fd)
        _sync_dir(stores_dir)
        _sync_dir(stores_dir.parent)
        for suffix in ('-wal', '-shm'):
            sidecar = Path(str(store_path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                _fail('SQLite sidecar appeared during retirement; HOLD')
        if _digest(store_path.read_bytes()) != reviewed['store_sha256']:
            _fail('Retired store bytes do not match the reviewed withdrawal; HOLD')
        receipt = {
            'deployment_id': current['deployment_id'],
            'epoch': current['epoch'],
            'store_path': current['store_path'],
            'store_sha256': reviewed['store_sha256'],
            'output_path': current['output_path'],
            'compensated': compensated,
            'effect_id': effect['packet']['effect_id'] if effect else None,
            'effect_sha256': effect['packet']['sha256'] if effect else None,
            'prior_registry': prior_registry,
            'retired_at_ns': __import__('time').time_ns(),
        }
        record['history'].append(receipt)
        record['state'] = 'RETIRED'
        record['current'] = None
        record['pending'] = None
        record['hold'] = None
        record['operation'] = None
        record['effect'] = None
        _save(path, record)
        return receipt
    finally:
        os.close(fd)


def status(registry, installation):
    exact_installation = _installation(installation, registry)
    path = _registry_path(registry)
    if not path.exists():
        stores = path.parent / (path.name + '.stores')
        if stores.exists() or stores.is_symlink():
            _fail('Registry is absent beside prior or partial authority data; HOLD')
        return {
            'state': 'EMPTY',
            'hold': None,
            'history_count': 0,
            'active_store_health': {'state': 'NOT_CHECKED', 'reason': 'registry_absent_no_active_authority'},
        }
    path = _canonical_registry(registry)
    fd = _lock(path)
    try:
        record = _read(path)
        current = record.get('current')
        if current and current.get('installation') != exact_installation:
            _fail('Status installation identity does not match the active deployment')
        result = {'state': record['state'], 'hold': record.get('hold'), 'history_count': len(record.get('history', []))}
        if current:
            result.update({k: current[k] for k in ('deployment_id', 'store_path', 'epoch', 'workload_sha256')})
        pending = record.get('pending')
        if pending:
            result['pending'] = {'kind': pending.get('kind'), 'state': pending.get('state')}
        operation = record.get('operation')
        if operation:
            result['operation'] = {'id': operation.get('id'), 'state': operation.get('state')}
        effect = record.get('effect')
        if effect:
            result['effect'] = {'effect_id': effect.get('packet', {}).get('effect_id'), 'state': effect.get('state')}
        health = {'state': 'NOT_CHECKED', 'reason': 'deployment_not_active'}
        if current and record.get('state') == 'ACTIVE':
            if record.get('hold'):
                health['reason'] = 'deployment_on_hold'
            elif record.get('operation') and record['operation'].get('state') not in ('COMPLETE', 'CANCELLED_PRE_DISPATCH'):
                health['reason'] = 'operation_unresolved'
            elif effect and (effect.get('state') != 'PUBLISHED' or not _published_effect_matches(effect)):
                health['reason'] = 'outward_effect_unresolved_or_changed'
            elif not effect and (not _output_parent_matches(current) or _output_exists(current)):
                health['reason'] = 'unknown_outward_effect_at_fixed_path'
            else:
                try:
                    _verify_store(current)
                except ContractError as error:
                    health = {'state': 'REFUSED', 'reason': str(error)}
                else:
                    health = {
                        'state': 'HEALTHY',
                        'bound': True,
                        'idle': True,
                        'runtime_match': True,
                        'epoch_match': True,
                        'path_match': True,
                    }
        result['active_store_health'] = health
        return result
    finally:
        os.close(fd)
