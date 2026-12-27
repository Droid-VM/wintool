#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""disk serve: the block device has the content of the image or of the partitions,
keeps other programs out of the file, and goes away however the server ends.
Needs root and ublk; skipped (77) without. Best in a virtual machine: it kills
servers while the kernel uses their devices."""

import errno
import fcntl
import hashlib
import json
import mmap
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

MIB = 1 << 20
ESP, DATA = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
LINUX = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
wintool = ""


def sh(*cmd, **kw):
    r = subprocess.run([str(c) for c in cmd], text=True, capture_output=True, **kw)
    assert r.returncode == 0, (cmd, r.returncode, r.stdout, r.stderr)
    return r.stdout


def run(*args):
    return subprocess.run([wintool, *map(str, args)], text=True, capture_output=True,
                          env={**os.environ, "WINTOOL_JSON_ERRORS": "1"})


def fails(code, *args, **details):
    r = run(*args)
    assert r.returncode == 1, (args, r.returncode, r.stdout, r.stderr)
    e = json.loads(r.stderr.splitlines()[-1])
    assert e["error_code"] == code and all(e["details"].get(k) == v for k, v in details.items()), (args, e)


def devices():
    path = "/sys/class/ublk-char"
    return sorted(os.listdir(path)) if os.path.isdir(path) else []


def wait_for(what, seconds=20):
    end = time.monotonic() + seconds
    while not what():
        assert time.monotonic() < end, "timeout"
        time.sleep(0.02)


class Served:
    def __init__(self, *args):
        self.p = subprocess.Popen([wintool, "disk", "serve", *map(str, args)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                  env={**os.environ, "WINTOOL_JSON_ERRORS": "1"})
        line = self.p.stdout.readline()
        assert line, self.p.communicate()
        self.ready = json.loads(line)
        assert self.ready["phase"] == "ready", self.ready
        self.dev = self.ready["device"]
        st = os.stat(self.dev)
        assert (os.major(st.st_rdev), os.minor(st.st_rdev)) == (self.ready["major"], self.ready["minor"])

    def end(self, how="stdin"):
        if how == "stdin":
            self.p.stdin.close()
            self.p.stdin = None
        else:
            self.p.send_signal(how)
        out, err = self.p.communicate(timeout=60)
        assert self.p.returncode == 0 and json.loads(out.splitlines()[-1]) == {"phase": "complete"}, (self.p.returncode, out, err)
        assert not os.path.exists(self.dev) and os.path.basename(self.dev).replace("ublkb", "ublkc") not in devices(), devices()
        return err

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        if kind:
            self.p.kill()
            print(self.p.communicate(), file=sys.stderr)
        elif self.p.poll() is None:
            self.end()


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb", buffering=0) as f:
        while block := f.read(4 * MIB):
            h.update(block)
    return h.hexdigest()


def disk_image(path, sector=512, mib=96):
    """A GPT disk with random data here and there."""
    rnd = random.Random(sector)
    with open(path, "wb") as f:
        f.truncate(mib * MIB)
    loop = sh("losetup", "-f", "--show", "-b", sector, path).strip()
    sh("sfdisk", "-q", loop, input=f"label: gpt\nstart={MIB // sector}, size={64 * MIB // sector}, type={LINUX}\n")
    sh("losetup", "-d", loop)
    with open(path, "r+b") as f:
        for _ in range(60):
            f.seek(rnd.randrange(2 * MIB, 60 * MIB))
            f.write(rnd.randbytes(rnd.randrange(1, 300000)))
    return path


def images(tmp):
    raw = disk_image(os.path.join(tmp, "a.img"))
    want = digest(raw)
    with Served(raw, "--read-only") as s:
        assert s.ready["size"] == 96 * MIB and s.ready["sector"] == 512 and s.ready["read_only"] is True, s.ready
        assert digest(s.dev) == want
        assert sh("blockdev", "--getro", s.dev).strip() == "1"
        try:
            with open(s.dev, "r+b", buffering=0) as f:
                f.write(bytes(4096))
                os.fsync(f)
            raise AssertionError("a read-only device was written")
        except OSError:
            pass
        # Odd places and sizes, past the page cache too.
        with open(raw, "rb") as f:
            data = f.read()
        rnd = random.Random(1)
        with open(s.dev, "rb") as f:
            for _ in range(300):
                at, n = rnd.randrange(len(data)), rnd.randrange(1, 3 * MIB)
                f.seek(at)
                assert f.read(n) == data[at:at + n], (at, n)
        sh("dd", f"if={s.dev}", "of=/dev/null", "bs=4M", "iflag=direct")
    with Served(disk_image(os.path.join(tmp, "k.img"), 4096), "--read-only") as s:
        assert s.ready["sector"] == 4096 and sh("blockdev", "--getss", s.dev).strip() == "4096", s.ready
        assert digest(s.dev) == digest(os.path.join(tmp, "k.img"))
        assert len(json.loads(sh("sfdisk", "--json", s.dev))["partitiontable"]["partitions"]) == 1

    q, over, v, z = (os.path.join(tmp, n) for n in ("a.qcow2", "over.qcow2", "a.vhdx", "z.qcow2"))
    sh("qemu-img", "convert", "-O", "qcow2", raw, q)
    sh("qemu-img", "convert", "-c", "-O", "qcow2", raw, z)
    sh("qemu-img", "convert", "-O", "vhdx", "-o", "subformat=dynamic", raw, v)
    sh("qemu-img", "create", "-q", "-f", "qcow2", "-b", q, "-F", "qcow2", over)
    sh("qemu-io", "-c", "write -P 7 5M 3M", "-c", "write -P 9 70M 64k", over)
    changed = os.path.join(tmp, "over.raw")
    sh("qemu-img", "convert", "-O", "raw", over, changed)
    for image, content in ((q, want), (z, want), (v, want), (over, digest(changed))):
        with Served(image, "--read-only") as s:
            assert s.ready["size"] == 96 * MIB and digest(s.dev) == content, image

    # A VHDX with a snapshot: what was written after it, and before.
    snap = os.path.join(tmp, "snap.avhdx")
    assert run("disk", "snapshot", v, snap).returncode == 0
    with Served(v, "--read-only") as s:
        assert digest(s.dev) == want
        # The parent is in use too, and what only looks still works.
        fails("disk_in_use", "disk", "merge", v, snap)
        fails("disk_in_use", "disk", "revert", v)
        assert run("disk", "layers", v).returncode == 0
    return raw, q


def others(raw, q):
    """While a disk is served read-only, others may read the file and not write it."""
    with Served(q, "--read-only"):
        assert run("disk", "list-partitions", q).returncode == 0
        fails("disk_in_use", "disk", "part-edit", q, "--partition", 1, "--label", "x", path=q)
        assert subprocess.run(["qemu-io", "-c", "write 0 512", q], capture_output=True).returncode != 0, "QEMU wrote it"
        assert subprocess.run(["qemu-img", "info", q], capture_output=True).returncode == 0
        with open(q, "r+b") as f:  # as crosvm does
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                raise AssertionError("the file is not locked")
            except BlockingIOError:
                pass
        with Served(q, "--read-only"):
            assert len(devices()) == 2, devices()
    # And it is not served while somebody else writes it.
    vm = subprocess.Popen(["qemu-io", q], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    vm.stdin.write(b"read 0 512\n")
    vm.stdin.flush()
    vm.stdout.readline()
    fails("disk_in_use", "disk", "serve", q, "--read-only", path=q)
    vm.communicate(b"quit\n")
    with open(raw, "r+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        fails("disk_in_use", "disk", "serve", raw, "--read-only", path=raw)
    with Served(raw, "--read-only"):
        pass


def endings(raw):
    for how in (signal.SIGTERM, signal.SIGINT, "stdin"):
        with Served(raw, "--read-only") as s:
            s.end(how)
    # The program that started it is gone.
    fifo = os.path.join(os.path.dirname(raw), "in")
    os.mkfifo(fifo)
    hold = os.open(fifo, os.O_RDWR)  # its stdin stays open
    code = ("import subprocess,sys,time\n"
            f"p=subprocess.Popen(sys.argv[1:],stdin=open({fifo!r}),stdout=subprocess.PIPE)\n"
            "print(p.stdout.readline().decode(),end='',flush=True); time.sleep(60)")
    parent = subprocess.Popen([sys.executable, "-c", code, wintool, "disk", "serve", raw, "--read-only"], stdout=subprocess.PIPE)
    assert json.loads(parent.stdout.readline())["phase"] == "ready" and devices()
    parent.kill()
    parent.wait()
    wait_for(lambda: not devices())
    os.close(hold)

    # Killed: its guard takes the device away, also in the middle of reading.
    for reading in (False, True):
        s = Served(raw, "--read-only")
        reader = subprocess.Popen(["dd", f"if={s.dev}", "of=/dev/null", "bs=1M", "iflag=direct"], stderr=subprocess.DEVNULL) if reading else None
        s.p.kill()
        s.p.wait()
        wait_for(lambda: not devices() and not os.path.exists(s.dev))
        if reader:
            reader.wait(timeout=20)
        s.p.communicate()
    # Killed with its guard: the next one clears up.
    s = Served(raw, "--read-only")
    guard = [int(p) for p in os.listdir("/proc") if p.isdigit() and
             open(f"/proc/{p}/comm").read().strip() == "wintool-guard"]
    assert len(guard) == 1, guard
    os.kill(guard[0], signal.SIGKILL)
    s.p.kill()
    s.p.communicate()
    wait_for(lambda: not os.path.exists(s.dev))
    left = devices()
    with Served(raw, "--read-only") as again:
        assert len(devices()) == 1, (left, devices(), again.ready)


def damage(raw):
    """A read that fails is an I/O error for the reader and a line on stderr, no more."""
    bad = shutil.copyfile(raw, raw + ".bad")
    with Served(bad, "--read-only") as s:
        os.truncate(bad, 50 * MIB)
        with open(s.dev, "rb", buffering=0) as f:
            f.seek(80 * MIB)
            try:
                f.read(4096)
                raise AssertionError("read what is not there")
            except OSError as e:
                assert e.errno == 5, e
            f.seek(10 * MIB)
            assert len(f.read(4096)) == 4096
        said = [json.loads(line) for line in s.end().splitlines() if line.startswith("{")]
        assert said and said[0]["phase"] == "request_error" and said[0]["details"]["request"] == "read", said


def partitions(tmp, sector):
    image = os.path.join(tmp, f"p{sector}.img")
    with open(image, "wb") as f:
        f.truncate(200 * MIB)
    loop = sh("losetup", "-f", "--show", "-P", "-b", sector, image).strip()
    try:
        spec = (("userdata", 1, 20, LINUX), ("esp", 21, 40, ESP), ("win 系统", 61, 100, DATA), ("odd", 170, 3, DATA))
        sh("sfdisk", "-q", loop, input=f"label: gpt\nsector-size: {sector}\n" + "".join(
            f'start={at * MIB // sector}, size={n * MIB // sector - (1 if name == "odd" else 0)}, type={t}, name="{name}"\n'
            for name, at, n, t in spec))
        wait_for(lambda: os.path.exists(loop + "p4"))
        rnd = random.Random(sector)
        for i in range(1, 5):
            with open(f"{loop}p{i}", "r+b") as f:
                f.write(rnd.randbytes(2 * MIB + sector * 3))
        real = {p["node"]: p for p in json.loads(sh("sfdisk", "--json", loop))["partitiontable"]["partitions"]}
        chosen = [f"{loop}p{i}" for i in (3, 2, 4)]
        with Served("--partitions", ",".join(chosen), "--read-only") as s:
            assert s.ready["sector"] == sector, s.ready
            sh("sfdisk", "--verify", s.dev)
            table = json.loads(sh("sfdisk", "--json", s.dev))["partitiontable"]
            shown = table["partitions"]
            assert len(shown) == 3 and table["id"] != json.loads(sh("sfdisk", "--json", loop))["partitiontable"]["id"], table
            for node, p in zip(chosen, shown):
                assert all(p.get(k) == real[node].get(k) for k in ("type", "uuid", "name", "size")), (p, real[node])
                assert p["start"] * sector % MIB == 0, p
                with open(s.dev, "rb") as a, open(node, "rb") as b:
                    a.seek(p["start"] * sector)
                    want = b.read()
                    assert a.read(len(want)) == want, node
            fails("disk_in_use", "volume", "info", chosen[0], path=chosen[0])
            fails("disk_in_use", "disk", "serve", "--partitions", chosen[1], "--read-only", path=chosen[1])
            assert run("volume", "info", f"{loop}p1").returncode == 0, "another partition is free"
        assert run("volume", "info", chosen[0]).returncode == 0
        fails("argument_repeated", "disk", "serve", "--partitions", f"{chosen[0]},{chosen[0]}", "--read-only")
        fails("argument_invalid", "disk", "serve", "--partitions", loop, "--read-only", name="--partitions")
        fails("file_unreadable", "disk", "serve", "--partitions", "/dev/none", "--read-only", path="/dev/none")
        assert not devices()
    finally:
        sh("losetup", "-d", loop)


def scribble(dev, model, seed, count=250, sector=512):
    """The same writes to the device and to `model`, large and small, direct and not."""
    rnd = random.Random(seed)
    direct, cached = os.open(dev, os.O_RDWR | os.O_DIRECT), os.open(dev, os.O_RDWR)
    page = mmap.mmap(-1, 4 * MIB)
    try:
        for i in range(count):
            n = rnd.choice((sector, 4096, 65536, 200000, 2 * MIB, 3 * MIB)) if i % 3 else rnd.randrange(1, 100000)
            at = rnd.randrange(len(model) - n)
            value = bytes(n) if i % 7 == 0 else rnd.randbytes(4096) * (n // 4096 + 1)
            if i % 2:
                n = max(sector, n // sector * sector)
                at = at // sector * sector
                page[:n] = value[:n]
                os.fsync(cached)  # direct writes do not see what the page cache holds
                assert os.pwrite(direct, memoryview(page)[:n], at) == n
            else:
                assert os.pwrite(cached, value[:n], at) == n
            model[at:at + n] = value[:n]
        os.fsync(cached)
    finally:
        os.close(direct)
        os.close(cached)


def same(path, model):
    with open(path, "rb") as f:
        for at in range(0, len(model), MIB):
            got = f.read(MIB)
            assert got == model[at:at + MIB], (path, f"differs in MiB {at // MIB}")


def checked(image, leaks=False):
    r = subprocess.run(["qemu-img", "check", image], text=True, capture_output=True)
    assert r.returncode == 0 or (leaks and r.returncode == 3), (image, r.returncode, r.stdout, r.stderr)


def writing(tmp, raw):
    with open(raw, "rb") as f:
        start = f.read()
    d = os.path.join(tmp, "w")
    os.mkdir(d)
    p = lambda name: os.path.join(d, name)
    shutil.copyfile(raw, p("w.img"))
    sh("qemu-img", "convert", "-O", "qcow2", raw, p("w.qcow2"))
    sh("qemu-img", "convert", "-c", "-O", "qcow2", raw, p("packed.qcow2"))
    sh("qemu-img", "convert", "-O", "qcow2", raw, p("snap.qcow2"))
    sh("qemu-img", "snapshot", "-c", "one", p("snap.qcow2"))
    sh("qemu-img", "convert", "-O", "qcow2", raw, p("base.qcow2"))
    sh("qemu-img", "create", "-q", "-f", "qcow2", "-b", p("base.qcow2"), "-F", "qcow2", p("over.qcow2"))
    sh("qemu-img", "convert", "-O", "vhdx", "-o", "subformat=dynamic", raw, p("w.vhdx"))
    sh("qemu-img", "convert", "-O", "vhdx", "-o", "subformat=dynamic", raw, p("child.vhdx"))
    assert run("disk", "snapshot", p("child.vhdx"), p("parent.avhdx")).returncode == 0
    kept = {n: digest(p(n)) for n in ("base.qcow2", "parent.avhdx")}
    for i, name in enumerate(("w.img", "w.qcow2", "packed.qcow2", "snap.qcow2", "over.qcow2", "w.vhdx", "child.vhdx")):
        image, model = p(name), bytearray(start)
        with Served(image) as s:
            assert s.ready["read_only"] is False and sh("blockdev", "--getro", s.dev).strip() == "0"
            fails("disk_in_use", "disk", "list-partitions", image, path=image)
            fails("disk_in_use", "disk", "serve", image, "--read-only", path=image)
            if name.endswith("qcow2"):
                assert subprocess.run(["qemu-img", "info", image], capture_output=True).returncode != 0, "QEMU opened it"
            scribble(s.dev, model, i)
            sh("blockdev", "--flushbufs", s.dev)
            same(s.dev, model)
            # Zeros and no longer needed: the first must read as zeros, the second may.
            sh("blkdiscard", "-f", "-z", "-o", 8 * MIB + 4096, "-l", 9 * MIB, s.dev)
            model[8 * MIB + 4096:17 * MIB + 4096] = bytes(9 * MIB)
            if name in ("w.img", "w.qcow2"):
                size = os.stat(image).st_blocks
                sh("blkdiscard", "-f", "-o", 20 * MIB, "-l", 30 * MIB, s.dev)
                model[20 * MIB:50 * MIB] = bytes(30 * MIB)
                assert os.stat(image).st_blocks < size, (name, "discard gave nothing back")
            same(s.dev, model)
        with Served(image, "--read-only") as s:
            same(s.dev, model)
        if name.endswith("qcow2"):
            checked(image)
            back = p("back.img")
            sh("qemu-img", "convert", "-O", "raw", image, back)
            same(back, model)
        # Again on top of it, with a file system of the kernel.
        with Served(image) as s:
            sh("mkfs.ext4", "-q", "-F", s.dev)
            os.makedirs(p("mnt"), exist_ok=True)
            sh("mount", s.dev, p("mnt"))
            blob = random.Random(i).randbytes(20 * MIB)
            with open(p("mnt/a"), "wb") as f:
                f.write(blob)
            sh("umount", p("mnt"))
        with Served(image, "--read-only") as s:
            sh("e2fsck", "-fn", s.dev)
            sh("mount", "-o", "ro", s.dev, p("mnt"))
            with open(p("mnt/a"), "rb") as f:
                assert f.read() == blob, name
            sh("umount", p("mnt"))
        if name.endswith("qcow2"):
            checked(image)
    assert kept == {n: digest(p(n)) for n in kept}, "a parent was written"
    sh("qemu-img", "convert", "-l", "one", "-O", "raw", p("snap.qcow2"), p("one.img"))
    same(p("one.img"), start)  # the snapshot in the image is as it was
    shutil.rmtree(d)


def killed(tmp):
    """Killed at any moment: what was flushed is there, and the image is right."""
    size = 400 * MIB
    for name, make in (("k.qcow2", ("qcow2",)), ("k.vhdx", ("vhdx", "-o", "subformat=dynamic")), ("k.raw", ("raw",))):
        image = os.path.join(tmp, name)
        sh("qemu-img", "create", "-q", "-f", *make, image, size)
        model, rnd = {}, random.Random(name)
        for turn in range(12):
            s = Served(image)
            fd = os.open(s.dev, os.O_RDWR | os.O_DIRECT)
            page = mmap.mmap(-1, 65536)
            stop = time.monotonic() + rnd.random() * 0.5 + 0.05
            killer = threading.Timer(stop - time.monotonic(), s.p.kill)
            killer.start()
            pending = {}
            try:
                while True:
                    for _ in range(rnd.randrange(1, 30)):
                        at = rnd.randrange(size // 65536)
                        value = rnd.randbytes(16) * 4096
                        page[:] = value
                        pending[at] = value
                        os.pwrite(fd, page, at * 65536)
                    os.fsync(fd)
                    model.update({k: [v] for k, v in pending.items()})
                    pending = {}
            except OSError:
                pass
            os.close(fd)
            killer.join()
            s.p.communicate()
            wait_for(lambda: not devices())
            for k, v in pending.items():  # one or the other, or a part of it
                model.setdefault(k, [bytes(65536)]).append(v)
            if name.endswith("qcow2"):
                checked(image, leaks=True)
            with Served(image, "--read-only") as again, open(again.dev, "rb") as f:
                for at, values in list(model.items()):
                    f.seek(at * 65536)
                    got = f.read(65536)
                    ok = got in values if len(values) == 1 else all(
                        any(got[i:i + 512] == v[i:i + 512] for v in values) for i in range(0, 65536, 512))
                    assert ok, (name, turn, at, len(values))
                    model[at] = [got]
        os.unlink(image)


def full(tmp):
    """The file system is full: the writer is told so, and what was there before stays."""
    room, small = os.path.join(tmp, "room.img"), os.path.join(tmp, "small")
    os.mkdir(small)
    for name, make in (("f.qcow2", ("qcow2",)), ("f.vhdx", ("vhdx", "-o", "subformat=dynamic")), ("f.raw", ("raw",))):
        sparse = open(room, "wb")
        sparse.truncate(120 * MIB)
        sparse.close()
        sh("mkfs.ext4", "-q", "-F", room)
        sh("mount", "-o", "loop", room, small)
        try:
            image = os.path.join(small, name)
            sh("qemu-img", "create", "-q", "-f", *make, image, 500 * MIB)
            s = Served(image)
            fd = os.open(s.dev, os.O_RDWR | os.O_DIRECT)
            page = mmap.mmap(-1, MIB)
            good = {}
            for i in range(300):
                value = random.Random(i).randbytes(4096) * 256
                page[:] = value
                try:
                    assert os.pwrite(fd, page, i * MIB) == MIB
                    os.fsync(fd)
                    good[i] = value
                except OSError as e:
                    assert e.errno == errno.ENOSPC, (name, e)
                    break
            assert 40 < len(good) < 120, (name, len(good))
            os.close(fd)
            # What is there can still be changed.
            with open(s.dev, "r+b", buffering=0) as f:
                f.seek(5 * MIB)
                f.write(bytes(range(256)) * 16)
                os.fsync(f)
            good[5] = bytes(range(256)) * 16 + good[5][4096:]
            said = [json.loads(line) for line in s.end().splitlines() if line.startswith("{")]
            assert said and said[0]["error_code"] == "disk_full" and said[0]["details"]["request"] in ("write", "flush"), (name, said)
            if name.endswith("qcow2"):
                checked(image, leaks=True)
            with Served(image, "--read-only") as s, open(s.dev, "rb") as f:
                for i, value in good.items():
                    f.seek(i * MIB)
                    assert f.read(MIB) == value, (name, i)
        finally:
            sh("umount", small)


def written_partitions(tmp, sector):
    image = os.path.join(tmp, f"wp{sector}.img")
    with open(image, "wb") as f:
        f.truncate(200 * MIB)
    loop = sh("losetup", "-f", "--show", "-P", "-b", sector, image).strip()
    try:
        sh("sfdisk", "-q", loop, input=f"label: gpt\nsector-size: {sector}\n" + "".join(
            f"start={at * MIB // sector}, size={n * MIB // sector}, type={t}\n" for at, n, t in ((1, 20, LINUX), (21, 40, ESP), (61, 100, DATA))))
        wait_for(lambda: os.path.exists(loop + "p3"))
        with open(image, "r+b") as f:  # everything has some content
            table = f.read(MIB)
            for at in range(1, 199):
                f.seek(at * MIB)
                f.write(random.Random(at).randbytes(512) * 2048)
        sh("blockdev", "--flushbufs", loop)
        with open(loop, "rb") as f:
            real = bytearray(f.read())
        with Served("--partitions", f"{loop}p2,{loop}p3") as s:
            with open(s.dev, "rb") as f:
                model = bytearray(f.read())
            assert model[MIB:41 * MIB] == real[21 * MIB:61 * MIB] and model[41 * MIB:141 * MIB] == real[61 * MIB:161 * MIB]
            scribble(s.dev, model, sector, sector=sector)
            sh("blockdev", "--flushbufs", s.dev)
            same(s.dev, model)
            assert run("volume", "info", f"{loop}p2").returncode == 1
            # A computer may write a new partition table: it reads it back, no more.
            sh("sfdisk", "-q", "--no-reread", "--force", "--wipe=always", s.dev, input="label: gpt\nsize=10MiB, name=other\n")
            assert json.loads(sh("sfdisk", "--json", s.dev))["partitiontable"]["partitions"][0]["name"] == "other"
            with open(s.dev, "rb") as f:
                f.seek(MIB)
                model[MIB:141 * MIB] = f.read(140 * MIB)
        real[21 * MIB:61 * MIB], real[61 * MIB:161 * MIB] = model[MIB:41 * MIB], model[41 * MIB:141 * MIB]
        sh("blockdev", "--flushbufs", loop)
        same(loop, real)
        assert real[:MIB] == table
        with Served("--partitions", f"{loop}p2", "--read-only") as s:
            assert len(json.loads(sh("sfdisk", "--json", s.dev))["partitiontable"]["partitions"]) == 1
    finally:
        sh("losetup", "-d", loop)


def main():
    global wintool
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /path/to/wintool", file=sys.stderr)
        return 2
    if os.geteuid() or not os.path.exists("/dev/ublk-control") or not shutil.which("qemu-img"):
        print("needs root, ublk and qemu-img")
        return 77
    wintool = os.path.abspath(sys.argv[1])
    assert not devices(), "something else uses ublk"
    with tempfile.TemporaryDirectory(prefix="wintool-serve-", dir=os.environ.get("TEST_DIR")) as tmp:
        tmp = os.path.realpath(tmp)
        raw, q = images(tmp)
        others(raw, q)
        endings(raw)
        damage(raw)
        for sector in (512, 4096):
            partitions(tmp, sector)
        writing(tmp, raw)
        killed(tmp)
        full(tmp)
        for sector in (512, 4096):
            written_partitions(tmp, sector)
        fails("argument_missing", "disk", "serve", "--read-only", name="DISK")
        fails("argument_unknown", "disk", "serve", raw, "--what", name="--what")
    print("serve_test: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
