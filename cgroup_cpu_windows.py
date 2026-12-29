#!/usr/bin/env python3
"""Lightweight Linux cgroup v2 CPU spike & hypervisor steal-time aggregator (stdlib only).

Samples `/proc/stat` and configured `/sys/fs/cgroup/.../cpu.stat` counters once per second,
aggregates them into compact 1-minute JSONL summaries (mean, p95, peak, above90, steal, io,
and per-cgroup shares), and stores a fixed rolling window of hourly files (`cpu-00.jsonl`..
`cpu-71.jsonl`) so disk usage stays strictly bounded without external log rotation.

Also provides a `--wait-for-headroom` gate for scheduled batch jobs that briefly defers
heavy work during CPU/steal/IO bursts without ever cancelling the job.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import math
import os
import pathlib
import sys
import time
from collections import Counter
from typing import Any, Callable, Mapping, NamedTuple, Sequence

DEFAULT_CGROUP_ROOT = pathlib.Path("/sys/fs/cgroup")
DEFAULT_PROC_STAT = pathlib.Path("/proc/stat")
DEFAULT_DATA_DIR = pathlib.Path.home() / ".local" / "share" / "cgroup-cpu-windows"
DEFAULT_HOURS = 72
DEFAULT_MAX_BUSY_PCT = 70.0
DEFAULT_QUIET_SAMPLES = 2


@dataclasses.dataclass(frozen=True)
class GroupSpec:
    label: str
    relpath: str
    is_glob: bool = False


class Reading(NamedTuple):
    wall: int
    clock: float
    ticks: tuple[int, ...]
    usage: dict[tuple[str, str], int]


def _resolve_under_root(root: pathlib.Path, relpath: str) -> pathlib.Path:
    cleaned = relpath.strip().lstrip("/")
    if not cleaned or "\0" in cleaned:
        raise ValueError(f"Invalid cgroup relative path: {relpath!r}")
    parts = pathlib.PurePosixPath(cleaned).parts
    if any(part in ("..", "") for part in parts):
        raise ValueError(f"Cgroup path must not contain '..': {relpath!r}")
    root_resolved = root.resolve()
    candidate = (root_resolved / pathlib.Path(*parts)).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"Cgroup path escapes root: {relpath!r}") from exc
    return candidate


def default_groups(uid: int | None = None) -> list[GroupSpec]:
    """Generic systemd user/system cgroup v2 groups requiring zero host-specific names."""
    resolved_uid = os.getuid() if (uid is None and hasattr(os, "getuid")) else (uid or 1000)
    user_base = f"user.slice/user-{resolved_uid}.slice/user@{resolved_uid}.service"
    return [
        GroupSpec("apps", f"{user_base}/app.slice"),
        GroupSpec("background", f"{user_base}/background.slice"),
        GroupSpec("system", "system.slice"),
    ]


def load_config(path: pathlib.Path) -> tuple[list[GroupSpec], dict[str, tuple[str, ...]]]:
    """Load group definitions and optional parent-to-child attribution map from JSON."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Config file must be a JSON object")

    groups: list[GroupSpec] = []
    for item in raw.get("groups", []):
        if not isinstance(item, dict) or "label" not in item or "path" not in item:
            raise ValueError("Each group entry requires 'label' and 'path'")
        label = str(item["label"]).strip()
        relpath = str(item["path"]).strip()
        if not label or not relpath:
            raise ValueError("Group 'label' and 'path' must be non-empty")
        is_glob = bool(item.get("glob", any(ch in relpath for ch in "*?[]")))
        groups.append(GroupSpec(label=label, relpath=relpath, is_glob=is_glob))

    parents: dict[str, tuple[str, ...]] = {}
    for parent, children in (raw.get("parents") or {}).items():
        if not isinstance(children, list):
            raise ValueError(f"Parent mapping for {parent!r} must be a list of child labels")
        parents[str(parent)] = tuple(str(c) for c in children)
    return groups, parents


def parse_group_arg(spec: str) -> GroupSpec:
    if "=" not in spec:
        raise ValueError(f"Invalid --group value {spec!r} (expected LABEL=RELPATH)")
    label, relpath = spec.split("=", 1)
    label, relpath = label.strip(), relpath.strip()
    if not label or not relpath:
        raise ValueError(f"Invalid --group value {spec!r} (label and path must be non-empty)")
    return GroupSpec(label=label, relpath=relpath, is_glob=any(ch in relpath for ch in "*?[]"))


def _read_cpu_usage_usec(cgroup_dir: pathlib.Path) -> int | None:
    try:
        text = (cgroup_dir / "cpu.stat").read_text(encoding="ascii")
    except OSError:
        return None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "usage_usec":
            try:
                val = int(parts[1])
                return val if val >= 0 else None
            except ValueError:
                return None
    return None


def read_snapshot(
    *,
    groups: Sequence[GroupSpec] | None = None,
    cgroup_root: pathlib.Path = DEFAULT_CGROUP_ROOT,
    proc_stat: pathlib.Path = DEFAULT_PROC_STAT,
    wall_fn: Callable[[], float] = time.time,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Reading:
    """Read kernel CPU tick totals and per-cgroup `usage_usec` counters."""
    first_line = proc_stat.read_text(encoding="ascii").splitlines()[0]
    fields = first_line.split()
    if len(fields) < 9 or fields[0] != "cpu":
        raise ValueError(f"Unexpected /proc/stat header: {first_line!r}")
    ticks = tuple(int(v) for v in fields[1:9])

    specs = list(groups) if groups is not None else default_groups()
    usage: dict[tuple[str, str], int] = {}
    root_resolved = cgroup_root.resolve()
    for spec in specs:
        if spec.is_glob:
            cleaned = spec.relpath.strip().lstrip("/")
            if ".." in pathlib.PurePosixPath(cleaned).parts:
                raise ValueError(f"Cgroup glob must not contain '..': {spec.relpath!r}")
            candidates = list(root_resolved.glob(cleaned))
        else:
            candidates = [_resolve_under_root(root_resolved, spec.relpath)]

        for path in candidates:
            try:
                resolved = path.resolve()
                resolved.relative_to(root_resolved)
            except (OSError, ValueError):
                continue
            usec = _read_cpu_usage_usec(resolved)
            if usec is not None:
                usage[(spec.label, resolved.name)] = usec

    return Reading(int(wall_fn()), float(clock_fn()), ticks, usage)


def compute_interval(
    before: Reading,
    after: Reading,
    *,
    cores: int | None = None,
    parents: Mapping[str, Sequence[str]] | None = None,
    min_elapsed: float = 0.75,
    max_elapsed: float = 1.5,
) -> dict[str, Any] | None:
    """Compute CPU execution, steal, I/O wait, and per-cgroup percentage shares."""
    elapsed = after.clock - before.clock
    if not (math.isfinite(elapsed) and min_elapsed <= elapsed <= max_elapsed):
        return None
    if len(before.ticks) != 8 or len(after.ticks) != 8:
        return None
    delta = [y - x for x, y in zip(before.ticks, after.ticks)]
    total = sum(delta)
    if total <= 0 or min(delta) < 0:
        return None

    cpu_count = max(1, int(cores or os.cpu_count() or 1))
    usage_totals: Counter[str] = Counter()
    max_change = 1.05 * elapsed * cpu_count * 1e6
    for key, value in after.usage.items():
        if key not in before.usage:
            continue
        change = value - before.usage[key]
        if 0 <= change <= max_change:
            usage_totals[key[0]] += change

    shares = {
        label: round(usec / (elapsed * cpu_count * 10000.0), 1)
        for label, usec in usage_totals.items()
    }
    for parent, children in (parents or {}).items():
        if parent in shares:
            rest = shares.pop(parent) - sum(shares.get(child, 0.0) for child in children)
            shares[f"other_{parent}"] = round(max(0.0, rest), 1)

    return {
        "at": after.wall,
        "exec": round(100.0 * (total - delta[3] - delta[4] - delta[7]) / total, 1),
        "steal": round(100.0 * delta[7] / total, 1),
        "io": round(100.0 * delta[4] / total, 1),
        "shares": shares,
    }


def summarize_samples(samples: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate 1-second interval rows into a compact 1-minute summary."""
    if not samples:
        raise ValueError("Cannot summarize an empty sample list")
    peak = max(samples, key=lambda row: row["exec"])
    values = sorted(row["exec"] for row in samples)
    count = len(values)
    share_sums: Counter[str] = Counter()
    for row in samples:
        share_sums.update(row.get("shares") or {})
    return {
        "at": samples[-1]["at"],
        "samples": count,
        "mean": round(sum(values) / count, 1),
        "p95": values[math.ceil(0.95 * count) - 1],
        "above90": sum(1 for v in values if v >= 90.0),
        "peak": peak,
        "mean_shares": {k: round(v / count, 1) for k, v in sorted(share_sums.items())},
        "max_shares": {
            k: max((row.get("shares") or {}).get(k, 0.0) for row in samples)
            for k in sorted(share_sums)
        },
    }


def save_summary(
    row: dict[str, Any],
    *,
    directory: pathlib.Path = DEFAULT_DATA_DIR,
    hours: int = DEFAULT_HOURS,
) -> pathlib.Path:
    """Append a summary to the rolling hourly ring buffer, truncating wrapped slots."""
    if hours < 1:
        raise ValueError("hours must be >= 1")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    hour = int(row["at"]) // 3600
    path = directory / f"cpu-{hour % hours:02d}.jsonl"
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "a", encoding="ascii") as handle:
        st = os.fstat(handle.fileno())
        if st.st_size > 0 and (int(st.st_mtime) // 3600 != hour):
            handle.truncate(0)
        handle.write(json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n")
    return path


def load_recent(
    minutes: int,
    *,
    directory: pathlib.Path = DEFAULT_DATA_DIR,
    hours: int = DEFAULT_HOURS,
    now: int | None = None,
) -> list[dict[str, Any]]:
    """Read recent 1-minute summaries from the rolling hourly ring buffer."""
    if minutes < 1:
        raise ValueError("minutes must be >= 1")
    if hours < 1:
        raise ValueError("hours must be >= 1")
    now_ts = int(time.time()) if now is None else int(now)
    since = now_ts - minutes * 60
    rows: list[dict[str, Any]] = []
    start_hour = max(since // 3600, now_ts // 3600 - hours + 1)
    for hour in range(start_hour, now_ts // 3600 + 1):
        slot = directory / f"cpu-{hour % hours:02d}.jsonl"
        try:
            with slot.open(encoding="ascii") as handle:
                for line in handle:
                    try:
                        row = json.loads(line)
                        if isinstance(row, dict) and since < row["at"] <= now_ts:
                            rows.append(row)
                    except (ValueError, KeyError, TypeError):
                        continue
        except FileNotFoundError:
            continue
    return rows


def has_capacity(row: Mapping[str, Any], *, max_busy_pct: float = DEFAULT_MAX_BUSY_PCT) -> bool:
    """Return True when total busy CPU (exec + steal + io) is within threshold."""
    if not (math.isfinite(max_busy_pct) and 1.0 <= max_busy_pct <= 100.0):
        raise ValueError("max_busy_pct must be between 1 and 100")
    busy = float(row["exec"]) + float(row["steal"]) + float(row["io"])
    return math.isfinite(busy) and busy <= max_busy_pct


def wait_for_headroom(
    seconds: int,
    *,
    max_busy_pct: float = DEFAULT_MAX_BUSY_PCT,
    quiet_samples: int = DEFAULT_QUIET_SAMPLES,
    max_wait_seconds: int = 90,
    read_fn: Callable[[], Reading] = read_snapshot,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
    cores: int | None = None,
) -> bool:
    """Briefly wait for consecutive quiet 1s samples; returns True if headroom found."""
    if seconds < 0:
        raise ValueError("seconds must be >= 0")
    if quiet_samples < 1:
        raise ValueError("quiet_samples must be >= 1")
    deadline = clock_fn() + min(max_wait_seconds, seconds)
    previous = read_fn()
    quiet = 0
    while True:
        remaining = deadline - clock_fn()
        if remaining <= 0:
            return False
        sleep_fn(min(1.0, remaining))
        current = read_fn()
        row = compute_interval(previous, current, cores=cores)
        if row is not None and has_capacity(row, max_busy_pct=max_busy_pct):
            quiet += 1
            if quiet >= quiet_samples:
                return True
        else:
            quiet = 0
        previous = current


def watch_loop(
    *,
    groups: Sequence[GroupSpec] | None = None,
    parents: Mapping[str, Sequence[str]] | None = None,
    directory: pathlib.Path = DEFAULT_DATA_DIR,
    hours: int = DEFAULT_HOURS,
    cgroup_root: pathlib.Path = DEFAULT_CGROUP_ROOT,
    proc_stat: pathlib.Path = DEFAULT_PROC_STAT,
) -> None:
    """Continuously sample once per second and persist 1-minute summaries."""
    previous = read_snapshot(groups=groups, cgroup_root=cgroup_root, proc_stat=proc_stat)
    samples: list[dict[str, Any]] = []
    while True:
        time.sleep(max(0.0, previous.clock + 1.0 - time.monotonic()))
        current = read_snapshot(groups=groups, cgroup_root=cgroup_root, proc_stat=proc_stat)
        if previous.wall // 60 != current.wall // 60 or len(samples) >= 60:
            if samples:
                save_summary(summarize_samples(samples), directory=directory, hours=hours)
                samples.clear()
        row = compute_interval(previous, current, parents=parents)
        if row is not None:
            samples.append(row)
        previous = current


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Lightweight Linux cgroup v2 CPU spike & steal-time aggregator."
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--watch", action="store_true", help="Sample every second and write 1-minute summaries")
    mode.add_argument(
        "--wait-for-headroom",
        type=int,
        metavar="SECONDS",
        help="Wait up to SECONDS (capped at 90s) for consecutive quiet CPU samples",
    )
    ap.add_argument("--minutes", type=int, default=60, help="Print recent 1-minute summaries (default 60)")
    ap.add_argument("--config", type=pathlib.Path, help="Optional JSON file defining cgroup groups and parents")
    ap.add_argument(
        "--group",
        action="append",
        default=[],
        metavar="LABEL=RELPATH",
        help="Add a cgroup relative path under --cgroup-root (repeatable)",
    )
    ap.add_argument("--data-dir", type=pathlib.Path, default=DEFAULT_DATA_DIR, help="Rolling ring-buffer directory")
    ap.add_argument("--hours", type=int, default=DEFAULT_HOURS, help="Rolling ring-buffer window in hours (default 72)")
    ap.add_argument("--cgroup-root", type=pathlib.Path, default=DEFAULT_CGROUP_ROOT)
    ap.add_argument("--proc-stat", type=pathlib.Path, default=DEFAULT_PROC_STAT)
    ap.add_argument("--max-busy-pct", type=float, default=DEFAULT_MAX_BUSY_PCT)
    ap.add_argument("--quiet-samples", type=int, default=DEFAULT_QUIET_SAMPLES)
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        groups: list[GroupSpec] = []
        parents: dict[str, tuple[str, ...]] = {}
        if args.config:
            groups, parents = load_config(args.config)
        for spec in args.group:
            groups.append(parse_group_arg(spec))
        resolved_groups = groups if groups else None

        if args.watch:
            watch_loop(
                groups=resolved_groups,
                parents=parents,
                directory=args.data_dir,
                hours=args.hours,
                cgroup_root=args.cgroup_root,
                proc_stat=args.proc_stat,
            )
            return 0
        if args.wait_for_headroom is not None:
            wait_for_headroom(
                args.wait_for_headroom,
                max_busy_pct=args.max_busy_pct,
                quiet_samples=args.quiet_samples,
                read_fn=lambda: read_snapshot(
                    groups=resolved_groups,
                    cgroup_root=args.cgroup_root,
                    proc_stat=args.proc_stat,
                ),
            )
            return 0
        for row in load_recent(args.minutes, directory=args.data_dir, hours=args.hours):
            print(json.dumps(row))
        return 0
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"[cgroup-cpu-windows] {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
