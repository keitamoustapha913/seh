"""Bounded cooperative Linux lifecycle observations, not containment.

The direct Popen child is deliberately left unreaped until the last scoped
observation. A WNOWAIT receipt and /proc start/session/group identity anchor
inspection to that child. Never signal a reaped or persisted identifier.
No observation excludes escaped descendants, delegated work or external effects.
"""
import os
from pathlib import Path
import signal
import subprocess
import time

SETTLE_SECONDS = 1.0
POLL_SECONDS = .05
STOP_SECONDS = .6
DRAIN_SECONDS = .25
MAX_SCAN = 65536
MAX_MEMBERS = 64


def process_stat(pid):
    # comm can contain spaces, newlines and closing parentheses.
    text = Path(f'/proc/{pid}/stat').read_text(errors='replace')
    fields = text.rsplit(')', 1)[1].split()
    return {'pid': int(text.split(' ', 1)[0]), 'state': fields[0],
            'ppid': int(fields[1]), 'pgid': int(fields[2]),
            'sid': int(fields[3]), 'start_ticks': int(fields[19])}


def boot_id():
    value = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not value:
        raise ValueError('missing boot identity')
    return value


def group_presence(pgid):
    # Signal zero is only an existence probe, not a delivery of a signal.
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False, None
    except PermissionError:
        return True, 'group_permission_denied'
    except OSError:
        return True, 'group_probe_failed'
    return True, None


def _identity(stat):
    return {k: stat[k] for k in ('pid', 'pgid', 'sid', 'start_ticks')}


def _proc_visibility():
    # Reject an explicitly restricted proc mount. This is NOT proof that all
    # host processes are visible; namespaces and hidden/escaped work remain.
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        left, right = line.split(' - ', 1)
        fields = left.split()
        if fields[4] == '/proc':
            fs = right.split()
            options = fields[5].split(',') + fs[2].split(',')
            if fs[0] != 'proc' or any(x.startswith('hidepid=') and x not in ('hidepid=0', 'hidepid=off') for x in options):
                return False
            return True
    return False


class ChildScope:
    """One invocation's owned child. Callers must not poll/reap independently."""
    def __init__(self, proc):
        self.proc = proc
        self.identity = None
        self.identity_error = None
        self.terminal = False
        self.signals = []
        self.stop_errors = []
        try:
            stat = process_stat(proc.pid)
            if stat['pid'] != proc.pid or stat['pgid'] != proc.pid or stat['sid'] != proc.pid:
                raise ValueError('unexpected initial scope')
            self.identity = {**_identity(stat), 'boot_id': boot_id()}
        except (OSError, ValueError, IndexError, KeyError):
            self.identity_error = 'initial_identity_unavailable'

    def exited(self):
        if self.terminal:
            return True
        if self.proc.returncode is not None:
            raise RuntimeError('child reaped outside lifecycle owner')
        result = os.waitid(os.P_PID, self.proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        self.terminal = result is not None and result.si_pid == self.proc.pid
        return self.terminal

    def _match(self):
        if self.identity is None:
            return False
        try:
            current = {**_identity(process_stat(self.proc.pid)), 'boot_id': boot_id()}
            return current == self.identity
        except (OSError, ValueError, IndexError, KeyError):
            return False

    def _signal(self, sig):
        # WNOWAIT keeps identity pinned even if the leader exits between this
        # test and killpg. Never signal if an exit has already been observed.
        if self.exited():
            return
        if not self._match():
            self.stop_errors.append('signal_identity_unavailable')
            return
        try:
            os.killpg(self.proc.pid, sig)
            self.signals.append(signal.Signals(sig).name)
        except ProcessLookupError:
            pass
        except OSError:
            self.stop_errors.append('signal_failed')

    def stop(self, deadline):
        """Bounded cleanup allowance; no descendant-only signals after exit."""
        if self.proc.returncode is not None or self.exited():
            return
        self._signal(signal.SIGTERM)
        until = min(deadline, time.monotonic() + STOP_SECONDS / 2)
        while not self.exited() and time.monotonic() < until:
            time.sleep(min(POLL_SECONDS, max(0, until-time.monotonic())))
        if not self.exited() and time.monotonic() < deadline:
            self._signal(signal.SIGKILL)
        while not self.exited() and time.monotonic() < deadline:
            time.sleep(min(POLL_SECONDS, max(0, deadline-time.monotonic())))

    def reap_if_exited(self):
        if self.proc.returncode is None and self.exited():
            self.proc.wait(timeout=.1)

    def abort(self):
        # Preserve original exceptions; never fall back to an unowned group.
        try:
            self.stop(time.monotonic()+STOP_SECONDS)
            self.reap_if_exited()
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            pass

    def sample(self, deadline):
        members = []
        errors = []
        seen_leader = False
        if not self._match():
            return {'members': [], 'errors': [self.identity_error or 'leader_identity_mismatch'], 'classification': 'unknown'}
        try:
            if not _proc_visibility():
                raise PermissionError('restricted proc view')
            with os.scandir('/proc') as entries:
                for i, entry in enumerate(entries):
                    if i >= MAX_SCAN or time.monotonic() >= deadline:
                        errors.append('proc_scan_budget'); break
                    if not entry.name.isdecimal():
                        continue
                    try:
                        member = process_stat(int(entry.name))
                    except (FileNotFoundError, ProcessLookupError):
                        continue  # unrelated or terminating process; resample while pinned
                    except (OSError, ValueError, IndexError, KeyError):
                        if 'proc_entry_unavailable' not in errors:
                            errors.append('proc_entry_unavailable')
                        continue
                    if member['pid'] == self.proc.pid:
                        seen_leader = _identity(member) == {k:self.identity[k] for k in ('pid','pgid','sid','start_ticks')}
                        if member['state'] not in ('Z','X','x'):
                            errors.append('leader_not_terminal_in_proc')
                        continue
                    if member['pgid'] == self.proc.pid or member['sid'] == self.proc.pid:
                        if len(members) >= MAX_MEMBERS:
                            errors.append('member_budget'); break
                        members.append(member)
        except (OSError, ValueError, IndexError):
            errors.append('proc_visibility_unavailable')
        if not seen_leader or not self._match():
            errors.append('leader_identity_unconfirmed')
        members.sort(key=lambda m: m['pid'])
        classification = ('unknown' if errors else 'leader_only' if not members else
                          'zombie_only' if all(m['state'] in ('Z','X','x') for m in members) else 'live_members')
        return {'members': members, 'errors': sorted(set(errors)), 'classification': classification}

    def finish(self, *, eof, reason, deadline, cancelled, tick=lambda: None):
        """Observe residual group/session while leader pins identity; then reap.

        Normal settling shares the approved run deadline, with a 1s cap.
        Interrupted collection receives only the caller's bounded cleanup window.
        No positive lifecycle outcome from an unconfirmed or partial scan.
        """
        begin = time.monotonic()
        end = min(deadline, begin+SETTLE_SECONDS) if reason is None else deadline
        first = last = None
        samples = 0
        outcome = 'leader_not_exited'
        if self.exited():
            while True:
                if cancelled():
                    reason = reason or 'cancelled'
                elif reason is None and time.monotonic() >= deadline:
                    reason = 'timeout'
                tick_reason = tick()
                if tick_reason:
                    reason = reason or tick_reason
                if samples and time.monotonic() >= end:
                    outcome = 'settle_deadline'; break
                last = self.sample(end)
                samples += 1
                if first is None:
                    first = last
                if last['classification'] == 'leader_only':
                    outcome = 'leader_only_observed'; break
                if last['errors']:
                    outcome = 'scope_observation_incomplete'; break
                if reason is not None or not eof:
                    outcome = 'interrupted_with_residual'; break
                if time.monotonic() >= end:
                    outcome = 'settle_deadline'; break
                time.sleep(min(POLL_SECONDS, max(0, end-time.monotonic())))
            if cancelled():
                reason = reason or 'cancelled'
            elif reason is None and time.monotonic() >= deadline:
                reason = 'timeout'
            self.reap_if_exited()
        # No positive result merely because a numeric group is now absent.
        present, probe_error = (True, None) if self.proc.returncode is None else group_presence(self.proc.pid)
        if probe_error:
            outcome = probe_error
        elif outcome == 'leader_only_observed' and present:
            outcome = 'group_present_after_reap'
        if outcome == 'leader_only_observed' and not eof:
            outcome = 'output_eof_unobserved'
        quiet = (self.proc.returncode is not None and eof and not present and
                 not probe_error and not self.stop_errors and outcome == 'leader_only_observed')
        return reason, {'process_group_present': present,
                        'quiescence': 'observed_group_absent' if quiet else 'uncertain',
                        'escaped_descendants_excluded': False,
                        'lifecycle': {'version': 1, 'scope': 'visible_linux_session_and_group_cooperative',
                                      'leader_identity': self.identity, 'identity_error': self.identity_error,
                                      'leader_exit_observed': self.terminal, 'leader_reaped': self.proc.returncode is not None,
                                      'classification': last['classification'] if last else 'unknown',
                                      'first_sample': first, 'last_sample': last, 'sample_count': samples,
                                      'settle_budget_ms': max(0, int((end-begin)*1000)),
                                      'observation_elapsed_ms': int((time.monotonic()-begin)*1000),
                                      'outcome': outcome, 'group_probe_error': probe_error,
                                      'signals_sent': self.signals, 'stop_errors': self.stop_errors,
                                      'external_effects_excluded': False, 'containment_established': False}}
