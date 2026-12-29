# Security Policy

- Stores aggregate CPU/cgroup counters only (no command lines, environment variables, or process arguments).
- Opens ring-buffer files with `O_NOFOLLOW` and `0600` permissions on POSIX, and refuses cgroup paths containing `..` or escaping `--cgroup-root`.
- Report security issues via GitHub Security Advisories on this repository.
