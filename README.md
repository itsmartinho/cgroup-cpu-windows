# cgroup-cpu-windows

Zero-dependency Python collector for Linux **cgroup v2** (`cpu.stat`) and `/proc/stat` that tracks 1-second CPU execution, hypervisor steal time, I/O wait, and per-service cgroup CPU shares into compact 1-minute summaries stored in a fixed 72-hour rolling ring buffer.

Designed for small 1–4 vCPU Linux VPSes where you want crisp forensic visibility into CPU spikes and steal time without running Prometheus/Grafana.

## Features

- **Zero dependencies:** Pure Python 3.10+ standard library.
- **Per-service attribution without process churn:** Reads `/sys/fs/cgroup/.../cpu.stat` (`usage_usec`) and supports optional `parents` subtraction (`other_<parent>`) so even short-lived transient units are accounted for.
- **Fixed-size rolling storage:** Writes one file per hour (`cpu-00.jsonl`..`cpu-71.jsonl`) opened with `O_NOFOLLOW` and `0600` permissions, automatically truncating slots when the window wraps.
- **Batch headroom gate (`--wait-for-headroom`):** Briefly defers heavy maintenance/indexing jobs until two consecutive 1-second samples have `exec + steal + io <= 70%`, capped at 90s so scheduled jobs are never cancelled.

## Usage

```bash
# Run as a background collector (e.g. systemd user service)
python3 cgroup_cpu_windows.py --watch --config config.example.json

# Print the last 60 minutes of 1-minute summaries (JSONL)
python3 cgroup_cpu_windows.py --minutes 60

# Wait up to 45s for CPU/steal/IO headroom before running a heavy batch job
python3 cgroup_cpu_windows.py --wait-for-headroom 45 --max-busy-pct 70
```

## Testing

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
