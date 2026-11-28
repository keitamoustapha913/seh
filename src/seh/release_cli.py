"""Local operator interface for the stable reviewed project workflow."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
from uuid import uuid4

from . import __version__
from .contracts import ContractError, encode
from .release_identity import verify_installation


MAX_WORKLOAD = 4_000_000


def _unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ContractError("Duplicate workload property: " + name)
        result[name] = value
    return result


def load_workload(path):
    path = Path(path).absolute()
    if path.resolve(strict=True) != path:
        raise ContractError("Use the canonical workload file")
    status = path.lstat()
    if not stat.S_ISREG(status.st_mode) or status.st_nlink != 1 or status.st_size > MAX_WORKLOAD:
        raise ContractError("Workload must be a bounded, unaliased regular file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_WORKLOAD + 1)
    if len(raw) > MAX_WORKLOAD:
        raise ContractError("Workload exceeds the byte limit")
    try:
        packet = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ContractError("Workload must be a UTF-8 JSON object") from error
    if type(packet) is not dict:
        raise ContractError("Workload must be a JSON object")
    return packet, sha256(raw).hexdigest()


def _write_exact(path, payload):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _show(value):
    print(json.dumps(value, indent=2, ensure_ascii=True, sort_keys=True), flush=True)


class LocalReview:
    """Save and display the complete private packet before reading one response."""

    def __init__(self, registry_parent):
        self.root = Path(registry_parent) / "operator-reviews"
        self.session = self.root / uuid4().hex

    def confirm(self, step, reviewed, exact_challenge):
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise ContractError("An interactive local terminal is required")
        parent = self.root.parent
        if parent.absolute().resolve(strict=True) != parent.absolute():
            raise ContractError("Use the canonical private review directory")
        self.root.mkdir(mode=0o700, exist_ok=True)
        status = self.root.lstat()
        if (not stat.S_ISDIR(status.st_mode) or status.st_uid != os.geteuid()
                or status.st_mode & 0o077):
            raise ContractError("Review directory is not private and owned")
        self.session.mkdir(mode=0o700, exist_ok=True)
        decision = self.session / uuid4().hex
        decision.mkdir(mode=0o700)
        raw = encode(reviewed)
        _write_exact(decision / "packet.json", raw)
        print("Review required for " + step, flush=True)
        print("Exact private packet " + str(decision / "packet.json"), flush=True)
        _show(reviewed)
        print("Type exactly " + exact_challenge, flush=True)
        try:
            reply = input("Local decision (blank stops): ")
        except EOFError:
            reply = ""
        matched = reply == exact_challenge
        _write_exact(decision / "decision.json", encode({
            "step": step,
            "packet_sha256": sha256(raw).hexdigest(),
            "challenge_sha256": sha256(exact_challenge.encode()).hexdigest(),
            "matched": matched,
            "provenance": "EXACT_LOCAL_TERMINAL",
            "operator_authenticated": False,
        }))
        if (decision / "packet.json").read_bytes() != raw:
            raise ContractError("Exact review packet changed before the action")
        if not matched:
            raise ContractError("Exact action declined. Saved records remain available.")
        return reply


def _parser():
    parser = argparse.ArgumentParser(prog="seh", description="SEH stable local reviewed project workflow")
    parser.add_argument("--version", action="version", version="SEH " + __version__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("inspect", "Inspect the exact installed release and workload"),
        ("status", "Inspect the saved deployment decision"),
        ("activate", "Review a fresh local deployment"),
        ("run", "Review implementation and its separate verification"),
        ("withdraw", "Review retirement and the recorded local output"),
    ):
        action = commands.add_parser(name, help=help_text)
        action.add_argument("--release", required=True, type=Path)
        if name != "inspect":
            action.add_argument("--registry", required=True, type=Path)
        if name in ("inspect", "activate", "run"):
            action.add_argument("--workload", required=True, type=Path)
        if name == "activate":
            action.add_argument("--output", required=True, type=Path)
    return parser


def _run_project(registry, installation, workload, workload_sha256, local_review):
    from . import release_gate, release_project

    with release_gate.open_active(registry, installation, workload_sha256) as active:
        operation_id = "REL-OP-" + uuid4().hex
        packet = {
            "operation_id": operation_id,
            "workload_sha256": workload_sha256,
            "installation_id": installation["installation_id"],
            "scope": "one local reviewed project with separate execution and verification",
        }
        packet_sha256 = sha256(encode(packet)).hexdigest()
        local_review.confirm("operation", packet, "OPERATE " + packet_sha256)
        active.begin_operation(operation_id, workload_sha256, packet_sha256)
        try:
            result = release_project.run_project(
                active.store, workload, local_review.confirm,
                before_implementation=active.mark_implementation_dispatch,
            )
        except (ContractError, OSError, KeyboardInterrupt):
            if active.cancel_before_dispatch():
                print("The local operation stopped before implementation dispatch.", file=sys.stderr)
            raise
        payload = encode(result) + b"\n"
        effect = active.prepare_known_file_effect(payload)
        approval = local_review.confirm("report publication", effect, release_gate.challenge(effect))
        active.publish_known_file_effect(payload, effect, approval)
        active.complete_operation()
    return result


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        installation = verify_installation(args.release)
        if args.command != "inspect":
            registry = args.registry.absolute()
            if registry != Path(installation["registry_path"]):
                raise ContractError("Use the approved deployment registry from the release profile")
        if args.command in ("inspect", "activate", "run"):
            from .release_project import validate_workload

            workload, workload_sha256 = load_workload(args.workload)
            validate_workload(workload)
        if args.command == "inspect":
            _show({"installation": installation, "workload_sha256": workload_sha256,
                   "private_workload": workload})
            return 0

        from . import release_gate

        if args.command == "status":
            _show(release_gate.status(registry, installation))
            return 0

        os.umask(0o077)
        review = LocalReview(registry.parent)
        if args.command == "activate":
            packet = release_gate.prepare_activation(registry, installation, workload_sha256,
                                                     args.output.absolute())
            reply = review.confirm("activation", packet, release_gate.challenge(packet))
            result = release_gate.activate(registry, installation, packet, reply)
        elif args.command == "withdraw":
            packet = release_gate.prepare_withdrawal(registry, installation)
            reply = review.confirm("withdrawal", packet, release_gate.challenge(packet))
            result = release_gate.withdraw(registry, installation, packet, reply)
        else:
            result = _run_project(registry, installation, workload, workload_sha256, review)
        _show(result)
    except (ContractError, OSError) as error:
        print("SEH refused the action. " + str(error), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("SEH operator action interrupted. Review the saved state.", file=sys.stderr)
        return 130
    return 0
