#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify `wintool image add-package` with and without `--progress`.

Checks:
1. Without `--progress`, stdout/stderr/exit-code behavior is unchanged (no NDJSON
   progress framing on stdout).
2. With `--progress`, failures still emit a parseable final JSON error line on
   stdout (`{"phase":"error",...}`) while preserving the exact exit code and
   stderr message.
3. When WINTOOL_TEST_ADD_PKG_DISK and WINTOOL_TEST_ADD_PKG are set, runs both
   modes on identical copies of the disk, verifying:
   - `--progress` emits monotonic NDJSON progress events ending with a single
     `{"phase":"complete","result":...}` line,
   - the `complete.result` payload matches the non-`--progress` stdout JSON.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile


def run(*cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def parse_ndjson(raw: bytes):
    lines = [ln for ln in raw.decode("utf-8").splitlines() if ln.strip()]
    assert lines, f"expected non-empty NDJSON stdout, got {raw!r}"
    return [json.loads(ln) for ln in lines]


def test_failure_modes(wintool: str):
    with tempfile.TemporaryDirectory(prefix="wintool-addpkg-prog-") as tmp:
        missing_disk = os.path.join(tmp, "missing.img")
        missing_pkg = os.path.join(tmp, "missing.cab")
        bogus_pkg = os.path.join(tmp, "bogus.cab")
        with open(bogus_pkg, "wb") as f:
            f.write(b"not-a-cab")

        cases = [
            # Usage error (missing PACKAGE)
            ["image", "add-package", missing_disk],
            # Unreadable package
            ["image", "add-package", missing_disk, missing_pkg],
            # Non-existent disk with existing non-PSFX package
            ["image", "add-package", missing_disk, bogus_pkg],
        ]

        for base_args in cases:
            plain = run(wintool, *base_args)
            prog = run(wintool, *base_args, "--progress")

            assert plain.returncode != 0, f"expected failure for {base_args}"
            assert plain.returncode == prog.returncode, (
                f"exit code changed for {base_args}: plain={plain.returncode} prog={prog.returncode}"
            )
            assert plain.stdout == b"", f"unexpected stdout without --progress: {plain.stdout!r}"
            assert plain.stderr == prog.stderr, (
                f"stderr differed for {base_args}: plain={plain.stderr!r} prog={prog.stderr!r}"
            )
            assert b"wintool:" in plain.stderr

            events = parse_ndjson(prog.stdout)
            last = events[-1]
            assert last.get("phase") == "error", f"final line not error: {last!r}"
            assert isinstance(last.get("error"), str) and last["error"], last
            assert isinstance(last.get("failed_phase"), str) and last["failed_phase"], last

        # Non-existent disk with existing non-PSFX package reaches preflight_image before failing.
        preflight_prog = run(wintool, "image", "add-package", missing_disk, bogus_pkg, "--progress")
        preflight_events = parse_ndjson(preflight_prog.stdout)
        assert [e.get("phase") for e in preflight_events] == ["preflight_image", "error"], preflight_events
        assert preflight_events[-1].get("failed_phase") == "preflight_image", preflight_events[-1]

        # `--progress` must also work when placed before DISK/PACKAGE.
        front = run(wintool, "image", "add-package", "--progress", missing_disk, missing_pkg)
        back = run(wintool, "image", "add-package", missing_disk, missing_pkg, "--progress")
        assert front.returncode == back.returncode
        assert front.stdout == back.stdout
        assert front.stderr == back.stderr


def copy_disk(src: str, dst: str):
    r = subprocess.run(["cp", "--reflink=auto", "--sparse=always", src, dst],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        shutil.copyfile(src, dst)
    os.chmod(dst, 0o600)


def test_real_package(wintool: str, disk_src: str, pkg_src: str):
    with tempfile.TemporaryDirectory(prefix="wintool-addpkg-real-",
                                     dir=os.path.dirname(os.path.abspath(disk_src))) as tmp:
        disk_plain = os.path.join(tmp, "plain.img")
        disk_prog = os.path.join(tmp, "prog.img")
        copy_disk(disk_src, disk_plain)
        copy_disk(disk_src, disk_prog)

        plain = run(wintool, "image", "add-package", disk_plain, pkg_src)
        assert plain.returncode == 0, f"plain add-package failed: {plain.stderr.decode()}"
        plain_lines = [ln for ln in plain.stdout.decode("utf-8").splitlines() if ln.strip()]
        assert len(plain_lines) == 1, f"plain mode must emit single JSON line, got {len(plain_lines)}"
        plain_obj = json.loads(plain_lines[0])
        assert "phase" not in plain_obj, f"plain mode must not wrap in progress frame: {plain_obj}"

        prog = run(wintool, "image", "add-package", disk_prog, pkg_src, "--progress")
        assert prog.returncode == 0, f"--progress add-package failed: {prog.stderr.decode()}"
        events = parse_ndjson(prog.stdout)
        assert len(events) >= 2, f"expected progress events + complete, got {events}"
        assert events[-1].get("phase") == "complete", f"last event must be complete: {events[-1]}"
        assert events[-1].get("result") == plain_obj, "complete.result differs from plain add-package JSON"

        # Verify monotonicity within each phase and expected flush/verify stages.
        last_phase = None
        last_done = 0
        seen_phases = []
        for ev in events[:-1]:
            ph = ev.get("phase")
            assert isinstance(ph, str) and ph, f"missing phase in {ev}"
            if not seen_phases or seen_phases[-1] != ph:
                seen_phases.append(ph)
            done = ev.get("done", 0)
            total = ev.get("total")
            if ph == last_phase:
                assert done >= last_done, f"progress went backwards in {ph}: {done} < {last_done}"
            if total:
                assert done <= total, f"done > total in {ev}"
            last_phase = ph
            last_done = done

        assert "flush_registry" in seen_phases, f"expected flush_registry in {seen_phases}"
        assert "verify_serviced_image" in seen_phases, f"expected verify_serviced_image in {seen_phases}"


def main():
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} /path/to/wintool")
    wintool = sys.argv[1]
    test_failure_modes(wintool)
    disk_src = os.environ.get("WINTOOL_TEST_ADD_PKG_DISK")
    pkg_src = os.environ.get("WINTOOL_TEST_ADD_PKG")
    if disk_src and pkg_src:
        test_real_package(wintool, disk_src, pkg_src)
    print("add_package_progress: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
