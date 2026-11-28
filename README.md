# SEH

SEH is a local command-line tool for running a reviewed Codex task. It lets you inspect the proposed work, approve an exact scope, run the task, and check the result against predefined requirements.

## Install from source for your Linux account

With `uv` and Python 3.14.10, run this from the repository root.

```sh
uv tool install --python 3.14.10 .
seh --version
```

`uv` creates a private environment for SEH and adds the command to your account's tool directory. If your shell cannot find `seh`, run `uv tool update-shell` and open a new terminal. `seh --version` should print `SEH 1.0.0`.

To build a wheel for later installation, run `uv build --wheel --python 3.14.10`. The wheel goes into `dist/`.

## Install the approved release for reviewed projects

Running a reviewed project requires the separate SEH 1.0.0 release kit and the environment listed in its `release-profile.json`. This release requires Linux x86-64 with kernel `6.8.0-149-generic`, the approved Python 3.14.10 executable, and the approved versions of the local tools. Use `uname -r` to check your running kernel. The installer uses the bundled wheels offline and writes the installation record SEH checks when you run a project.

Set the first three values below using the release kit directory, the approved Python executable, and the trusted manifest digest from the release decision. Use a fresh virtual environment path inside a private directory you own.

```sh
kit_dir="$(realpath /path/to/seh-1.0.0)"
approved_python="/absolute/path/to/python3.14"
approved_digest="REPLACE_WITH_APPROVED_MANIFEST_SHA256"
reviewed_env="$HOME/.local/share/seh-reviewed/1.0.0-venv"

install -d -m 700 "$(dirname "$reviewed_env")"
"$approved_python" -I "$kit_dir/install.py" \
  --kit "$kit_dir" \
  --expected-manifest-sha256 "$approved_digest" \
  --venv "$reviewed_env"
"$reviewed_env/bin/seh" --version
"$reviewed_env/bin/seh" --help
```

Follow `INSTALL_AND_OPERATE.md` in the release kit to set up the approved Codex configuration and run your first reviewed project.

See [DISTRIBUTION_NOTICE.md](DISTRIBUTION_NOTICE.md) for the distribution terms.
