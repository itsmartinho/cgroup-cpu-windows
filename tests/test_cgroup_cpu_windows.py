"""Unit tests for cgroup-cpu-windows."""
from __future__ import annotations

import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

import cgroup_cpu_windows as ccw


class CgroupCpuWindowsTests(unittest.TestCase):
    def test_read_snapshot_and_compute_interval_with_parent_subtraction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cg = root / "cgroup"
            app_dir = cg / "user.slice" / "app.slice"
            svc_dir = app_dir / "web.service"
            svc_dir.mkdir(parents=True)
            proc = root / "stat"

            proc.write_text("cpu  100 0 50 800 20 0 0 30 0 0\n", encoding="ascii")
            (app_dir / "cpu.stat").write_text("usage_usec 1000000\n", encoding="ascii")
            (svc_dir / "cpu.stat").write_text("usage_usec 400000\n", encoding="ascii")

            groups = [
                ccw.GroupSpec("apps", "user.slice/app.slice"),
                ccw.GroupSpec("web", "user.slice/app.slice/web.service"),
            ]
            r1 = ccw.read_snapshot(
                groups=groups,
                cgroup_root=cg,
                proc_stat=proc,
                wall_fn=lambda: 1700000000.0,
                clock_fn=lambda: 100.0,
            )

            proc.write_text("cpu  160 0 70 820 30 0 0 40 0 0\n", encoding="ascii")
            (app_dir / "cpu.stat").write_text("usage_usec 1800000\n", encoding="ascii")
            (svc_dir / "cpu.stat").write_text("usage_usec 900000\n", encoding="ascii")

            r2 = ccw.read_snapshot(
                groups=groups,
                cgroup_root=cg,
                proc_stat=proc,
                wall_fn=lambda: 1700000001.0,
                clock_fn=lambda: 101.0,
            )

            # delta ticks: user+60, sys+20, idle+20, io+10, steal+10 => total=120
            row = ccw.compute_interval(r1, r2, cores=2, parents={"apps": ("web",)})
            self.assertIsNotNone(row)
            assert row is not None
            self.assertEqual(row["exec"], round(100.0 * 80 / 120, 1))
            self.assertEqual(row["io"], round(100.0 * 10 / 120, 1))
            self.assertEqual(row["steal"], round(100.0 * 10 / 120, 1))
            # apps = 800_000 usec / (1 * 2 * 10000) = 40.0%, web = 500_000 -> 25.0%, other_apps = 15.0%
            self.assertEqual(row["shares"]["web"], 25.0)
            self.assertEqual(row["shares"]["other_apps"], 15.0)
            self.assertNotIn("apps", row["shares"])

    def test_interval_rejects_bad_elapsed_and_counter_reset(self) -> None:
        r1 = ccw.Reading(100, 10.0, (100, 0, 50, 800, 10, 0, 0, 0), {})
        r_jump = ccw.Reading(105, 15.0, (150, 0, 60, 900, 10, 0, 0, 0), {})
        r_reset = ccw.Reading(101, 11.0, (90, 0, 50, 800, 10, 0, 0, 0), {})
        self.assertIsNone(ccw.compute_interval(r1, r_jump, cores=2))
        self.assertIsNone(ccw.compute_interval(r1, r_reset, cores=2))

    def test_summarize_samples_metrics(self) -> None:
        samples = [
            {"at": 1001, "exec": 20.0, "steal": 1.0, "io": 0.5, "shares": {"web": 10.0}},
            {"at": 1002, "exec": 95.0, "steal": 2.0, "io": 1.0, "shares": {"web": 60.0}},
            {"at": 1003, "exec": 50.0, "steal": 0.0, "io": 0.0, "shares": {"web": 20.0}},
        ]
        summary = ccw.summarize_samples(samples)
        self.assertEqual(summary["samples"], 3)
        self.assertEqual(summary["above90"], 1)
        self.assertEqual(summary["peak"]["at"], 1002)
        self.assertEqual(summary["mean_shares"]["web"], 30.0)
        self.assertEqual(summary["max_shares"]["web"], 60.0)

    def test_ring_buffer_save_wrap_and_load_recent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data = pathlib.Path(td)
            # Save old entry in slot 0 (hour 0), then overwrite slot 0 at hour 72
            old_path = ccw.save_summary({"at": 60, "exec": 10.0}, directory=data, hours=72)
            os.utime(old_path, (60, 60))

            now_ts = 72 * 3600 + 120
            new_path = ccw.save_summary({"at": now_ts - 30, "exec": 42.0}, directory=data, hours=72)
            self.assertEqual(old_path, new_path)
            lines = new_path.read_text(encoding="ascii").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["exec"], 42.0)

            recent = ccw.load_recent(10, directory=data, hours=72, now=now_ts)
            self.assertEqual([r["exec"] for r in recent], [42.0])

    def test_wait_for_headroom_waits_for_two_quiet_samples(self) -> None:
        clock = [0.0]
        # Readings: 0 -> 1 busy (90%), 1 -> 2 quiet (30%), 2 -> 3 quiet (20%)
        readings = iter([
            ccw.Reading(100, 0.0, (0, 0, 0, 0, 0, 0, 0, 0), {}),
            ccw.Reading(101, 1.0, (90, 0, 0, 10, 0, 0, 0, 0), {}),
            ccw.Reading(102, 2.0, (120, 0, 0, 80, 0, 0, 0, 0), {}),
            ccw.Reading(103, 3.0, (140, 0, 0, 160, 0, 0, 0, 0), {}),
        ])

        def fake_sleep(sec: float) -> None:
            clock[0] += sec

        ok = ccw.wait_for_headroom(
            10,
            max_busy_pct=70.0,
            quiet_samples=2,
            read_fn=lambda: next(readings),
            sleep_fn=fake_sleep,
            clock_fn=lambda: clock[0],
            cores=2,
        )
        self.assertTrue(ok)
        self.assertEqual(clock[0], 3.0)

    def test_path_traversal_and_invalid_config_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proc = root / "stat"
            proc.write_text("cpu  10 0 10 80 0 0 0 0 0 0\n", encoding="ascii")
            with self.assertRaises(ValueError):
                ccw.read_snapshot(
                    groups=[ccw.GroupSpec("evil", "../../etc")],
                    cgroup_root=root,
                    proc_stat=proc,
                )

    @unittest.skipIf(sys.platform == "win32", "Requires POSIX O_NOFOLLOW and chmod modes")
    def test_posix_nofollow_and_private_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data = pathlib.Path(td) / "out"
            path = ccw.save_summary({"at": 3600, "exec": 5.0}, directory=data, hours=24)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            target = pathlib.Path(td) / "decoy.jsonl"
            target.write_text("", encoding="ascii")
            slot = data / "cpu-02.jsonl"
            os.symlink(target, slot)
            with self.assertRaises(OSError):
                ccw.save_summary({"at": 7200, "exec": 5.0}, directory=data, hours=24)


if __name__ == "__main__":
    unittest.main()
