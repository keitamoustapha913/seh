# SEH

SEH lets you open a Markdown specification, review its requirements, and work with Codex from your terminal.

## Install

Run this from the repository on Linux with `uv` and Python 3.12 or newer.

```sh
uv tool install .
```

If your terminal cannot find `seh`, run `uv tool update-shell` and open a new terminal.

## Open a specification

1. Open a terminal in the folder containing your Markdown files and type `seh`.
2. Inside SEH, type `@` and press Enter to open the file picker.
3. Choose a Markdown file or a folder of Markdown files. SEH displays the imported specification so you can review it.

Use `/` to see the actions available for the current session. To use Codex features, have the Codex CLI installed and signed in.

See [DISTRIBUTION_NOTICE.md](DISTRIBUTION_NOTICE.md) for the distribution terms.
