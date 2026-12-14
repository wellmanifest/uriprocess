# URP-PATH-001: Unsafe path, symlink, special file or inventory limit

- **Severity**: ERROR
- **Declared in**: `policy.json` (`errors.URP-PATH-001`)
- **Emitted by**: `operations/urp_io.py` (`safe_relpath`, `read_file`, `walk_regular_files`), `operations/conformance.py` (`scan_uri_links`)

## Situation

A path or filesystem walk violated confinement or safe-IO guarantees: empty path,
NUL bytes, backslashes, absolute paths, `..` traversal segments, symlinks in
ancestors or leaf nodes, non-regular files (FIFO/device/socket), or exceeding the
maximum file inventory count.

## Remediation

1. Replace absolute paths, backslashes, or `..` segments with clean relative
   POSIX paths inside the package root.
2. Remove symlinks and special files from the package tree and ensure the file
   count stays within bounded inventory limits.
3. Re-run conformance (`make test`).

## Do not

- Do not follow symlinks with `O_NOFOLLOW` removed or widen filesystem escape paths.
