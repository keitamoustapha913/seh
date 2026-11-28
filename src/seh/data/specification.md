# Safe cleanup tool

The command `clean --dry-run` must report the target file that it would remove.
A valid dry-run invocation exits successfully.
During a dry-run, the target file must not be modified or deleted, even temporarily.
