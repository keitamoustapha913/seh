"""Verify the frozen release kit and the supported installed runtime."""
from hashlib import file_digest, sha256
from importlib import metadata
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import sys
from zipfile import BadZipFile, ZipFile

from . import __version__, recovery
from .contracts import ContractError, decode, encode
from .store import runtime_payload_identity


MANIFEST = "MANIFEST.sha256"
PROFILE = "release-profile.json"
TOOLS = ("bwrap", "codex", "git")
SHA256 = re.compile(r"[0-9a-f]{64}")


def file_sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def _named_files(root, lines):
    entries = {}
    for line in lines:
        checksum, separator, name = line.partition("  ")
        relative = PurePosixPath(name)
        if (not separator or not SHA256.fullmatch(checksum) or relative.is_absolute()
                or relative.as_posix() != name or not relative.parts
                or ".." in relative.parts or name in entries or name == MANIFEST):
            raise ContractError("Invalid release manifest entry")
        target = root / relative
        status = target.lstat()
        if target.resolve() != target or not stat.S_ISREG(status.st_mode) or status.st_nlink != 1:
            raise ContractError("Release artifacts must be regular, unaliased files")
        if file_sha256(target) != checksum:
            raise ContractError("Release artifact checksum differs: " + name)
        entries[name] = checksum
    return entries


def check_release_directory(directory):
    """Return the exact checked directory, manifest entries and manifest digest."""
    try:
        root = Path(directory).absolute()
        manifest = root / MANIFEST
        if root.resolve(strict=True) != root or not root.is_dir():
            raise ContractError("Use the canonical release directory")
        status = manifest.lstat()
        if not stat.S_ISREG(status.st_mode) or status.st_nlink != 1 or status.st_size > 256_000:
            raise ContractError("Release manifest must be a bounded regular file")
        original = manifest.read_bytes()
        entries = _named_files(root, original.decode("ascii").splitlines())
        inventory = {
            path.relative_to(root).as_posix()
            for path in root.rglob("*")
            if path.is_file() or path.is_symlink()
        }
        if PROFILE not in entries or inventory != set(entries) | {MANIFEST}:
            raise ContractError("Release artifact inventory differs from the manifest")
    except (OSError, UnicodeError) as error:
        raise ContractError("Release directory or manifest cannot be read") from error
    return root, entries, sha256(original).hexdigest()


def _wheel_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _verify_wheels(root, entries, expected):
    if not isinstance(expected, dict) or "seh-foundation" not in expected:
        raise ContractError("Release profile is missing its runtime wheels")
    distributions = list(metadata.distributions())
    names = {_wheel_name(dist.metadata["Name"]): dist for dist in distributions}
    if len(names) != len(distributions) or set(names) != set(expected):
        raise ContractError("Installed distributions differ from the release profile")
    if set(expected.values()) != {name for name in entries if name.endswith(".whl")}:
        raise ContractError("Wheel inventory differs from the release profile")
    for name, relative in expected.items():
        if not relative.startswith("wheelhouse/") or not relative.endswith(".whl"):
            raise ContractError("Runtime wheels must be stored in the release wheelhouse")
        distribution = names[name]
        with ZipFile(root / relative) as wheel:
            for member in wheel.infolist():
                if member.is_dir() or member.filename.endswith(".dist-info/RECORD"):
                    continue
                member_path = PurePosixPath(member.filename)
                if member_path.is_absolute() or ".." in member_path.parts:
                    raise ContractError("Runtime wheel contains an invalid member path")
                installed = distribution.locate_file(member.filename)
                if not installed.is_file() or installed.read_bytes() != wheel.read(member):
                    raise ContractError("Installed wheel contents differ: " + name)
    return {name: distribution.version for name, distribution in sorted(names.items())}


def _environment(profile):
    if (sys.platform != "linux" or os.getuid() != os.geteuid() or os.geteuid() == 0
            or type(profile["effective_uid"]) is not int or os.geteuid() != profile["effective_uid"]
            or platform.machine() != profile["architecture"] or platform.release() != profile["kernel"]
            or platform.python_version() != profile["python_version"]):
        raise ContractError("Unsupported release operating environment")
    python = Path(sys.executable).resolve(strict=True)
    if file_sha256(python) != profile["python_sha256"]:
        raise ContractError("Unsupported release interpreter")
    tools = {}
    for name in TOOLS:
        discovered = shutil.which(name)
        if discovered is None:
            raise ContractError("Missing release tool: " + name)
        executable = Path(discovered).resolve(strict=True)
        checksum = file_sha256(executable)
        if checksum != profile["tools"][name]:
            raise ContractError("Release tool identity differs: " + name)
        tools[name] = {"path": str(executable), "sha256": checksum}
    codex_home = os.environ.get("CODEX_HOME")
    if not codex_home:
        raise ContractError("Set the reviewed private Codex environment")
    configuration = Path(codex_home).resolve(strict=True) / "config.toml"
    if file_sha256(configuration) != profile["codex_configuration_sha256"]:
        raise ContractError("Reviewed Codex configuration differs")
    ownership = recovery.boot_context()
    return {
        "machine_sha256": ownership["machine_sha256"],
        "boot_id": ownership["boot_id"],
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "python": str(python),
        "python_version": platform.python_version(),
        "python_sha256": profile["python_sha256"],
        "effective_uid": os.geteuid(),
        "tools": tools,
        "codex_configuration": str(configuration),
        "codex_configuration_sha256": profile["codex_configuration_sha256"],
    }


def verify_installation_record(prefix, manifest_sha256, profile_sha256, runtime_wheels):
    """Require the private completion record for the exact approved kit."""
    path = Path(prefix) / "INSTALLATION_READY.json"
    try:
        status = path.lstat()
        if (not stat.S_ISREG(status.st_mode) or status.st_nlink != 1
                or status.st_uid != os.geteuid() or status.st_mode & 0o077
                or status.st_size > 64_000):
            raise ContractError("Installer completion record is not a private regular file")
        raw = path.read_bytes()
        if decode(raw) != {
            "format": 1,
            "manifest_sha256": manifest_sha256,
            "profile_sha256": profile_sha256,
            "runtime_wheels": runtime_wheels,
            "uv_pip_check": "PASS",
        }:
            raise ContractError("Installer completion record differs from the approved kit")
    except ContractError:
        raise
    except (OSError, ValueError) as error:
        raise ContractError("Installer completion record is unavailable") from error
    return sha256(raw).hexdigest()


def verify_installation(directory):
    """Measure the installation before granting access to deployment state."""
    root, entries, manifest_sha256 = check_release_directory(directory)
    try:
        profile = decode((root / PROFILE).read_bytes())
        runtime = runtime_payload_identity()
        if (profile["format"] != 1 or profile["scope"] != "local-reviewed-project-v1"
                or profile["runtime"] != runtime or runtime["application"] != __version__
                or metadata.version("seh-foundation") != __version__):
            raise ContractError("Installed SEH does not match the release profile")
        registry_path = Path(profile["registry_path"])
        if (not registry_path.is_absolute() or str(registry_path) != profile["registry_path"]
                or registry_path != registry_path.resolve(strict=False)):
            raise ContractError("Release profile deployment registry must be canonical")
        environment = _environment(profile)
        installer_record = verify_installation_record(
            sys.prefix, manifest_sha256, entries[PROFILE], profile["runtime_wheels"]
        )
        environment["dependencies"] = _verify_wheels(root, entries, profile["runtime_wheels"])
    except ContractError:
        raise
    except (BadZipFile, KeyError, OSError, TypeError, ValueError) as error:
        raise ContractError("Release installation or profile could not be verified") from error
    environment_sha256 = sha256(encode(environment)).hexdigest()
    subject = {
        "runtime": runtime,
        "manifest_sha256": manifest_sha256,
        "environment_sha256": environment_sha256,
        "installer_completion_sha256": installer_record,
        "release_directory": str(root),
        "registry_path": str(registry_path),
    }
    return {
        **subject,
        "installation_id": sha256(encode(subject)).hexdigest(),
        "environment": environment,
    }
