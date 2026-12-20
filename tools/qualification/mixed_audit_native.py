#!/usr/bin/env python3
"""Native mixed-version audit qualification. No build, installation or user roots.

The signing seed below is RFC 8032's PUBLIC test vector, NEVER an operator key.
Results certify only the supplied hash-pinned executables on the recorded host.
"""
import argparse
import base64
import ctypes
import datetime
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid

OUTPUT_LIMIT = 64 * 1024
FILE_LIMIT = 16 * 1024 * 1024
TIMEOUT = 45
GROUP_LIMIT = 4096
PROCESS_TABLE_LIMIT = 65536
CLEANUP_TIMEOUT = 3
FIXTURE_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
FIXTURE_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    require(stat.S_ISREG(path.lstat().st_mode), f"not a regular file: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_bytes(path):
    require(stat.S_ISREG(path.lstat().st_mode), f"not a regular fixture file: {path}")
    with path.open("rb") as handle:
        body = handle.read(FILE_LIMIT + 1)
    require(len(body) <= FILE_LIMIT, f"fixture file exceeds limit: {path}")
    return body


def save_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def isolated_env(root):
    # No caller TIRITH_*, proxy, credentials, shell initialization or user paths.
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(root),
           "LANG": "C", "LC_ALL": "C", "TIRITH_OFFLINE": "1",
           "TIRITH_LOG": "1", "TIRITH_AUDIT_DEBUG": "1"}
    for kind in ("CONFIG", "DATA", "STATE", "CACHE"):
        directory = root / kind.lower()
        directory.mkdir(mode=0o700)
        env[f"XDG_{kind}_HOME"] = str(directory)
    temp = root / "tmp"
    temp.mkdir(mode=0o700)
    env.update(TMPDIR=str(temp), TMP=str(temp), TEMP=str(temp))
    return env


def require_process_observation():
    required = ("waitid", "P_PID", "WEXITED", "WSTOPPED", "WNOHANG", "WNOWAIT",
                "CLD_EXITED", "CLD_KILLED", "CLD_DUMPED", "CLD_STOPPED")
    require(all(hasattr(os, name) for name in required) and callable(getattr(os, "waitid", None)),
            "owned process cleanup requires Python os.waitid with WNOWAIT; no reaping fallback is safe")
    require(sys.platform == "darwin" or sys.platform.startswith("linux"),
            "owned group observation is supported only on native macOS and Linux")
    require(signal.getsignal(signal.SIGCHLD) != signal.SIG_IGN,
            "SIGCHLD must retain waitable children for owned cleanup")
    if sys.platform == "darwin":
        _darwin_proc()
    else:
        require(Path("/proc/self/stat").is_file(), "native procfs is required for group observation")


class _BsdShortInfo(ctypes.Structure):
    # Darwin SDK sys/proc_info.h: struct proc_bsdshortinfo (64 bytes).
    _fields_ = [(name, ctypes.c_uint32) for name in ("pid", "ppid", "pgid", "status")]
    _fields_ += [("comm", ctypes.c_char * 16)]
    _fields_ += [(name, ctypes.c_uint32) for name in
                ("flags", "uid", "gid", "ruid", "rgid", "svuid", "svgid", "reserved")]


class _FdInfo(ctypes.Structure):
    # Darwin sys/proc_info.h: proc_fdinfo, returned by PROC_PIDLISTFDS.
    _fields_ = [("fd", ctypes.c_int32), ("kind", ctypes.c_uint32)]


class _VnodeFdInfo(ctypes.Structure):
    # vnode_fdinfo: proc_fileinfo followed by vnode_info (starts with vinfo_stat).
    # Only the open flags and the device/inode pair are needed.
    _fields_ = [("flags", ctypes.c_uint32), ("rest_fileinfo", ctypes.c_byte * 20),
                ("dev", ctypes.c_uint32), ("mode", ctypes.c_uint16), ("links", ctypes.c_uint16),
                ("ino", ctypes.c_uint64), ("rest_vnode", ctypes.c_byte * 136)]


_LIBPROC = None


def _darwin_proc():
    global _LIBPROC
    if _LIBPROC is None:
        library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        library.proc_listpids.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
        library.proc_listpids.restype = ctypes.c_int
        library.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
        library.proc_pidinfo.restype = ctypes.c_int
        library.proc_pidfdinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        library.proc_pidfdinfo.restype = ctypes.c_int
        require(ctypes.sizeof(_BsdShortInfo) == 64 and ctypes.sizeof(_FdInfo) == 8
                and ctypes.sizeof(_VnodeFdInfo) == 176, "unsupported Darwin process-info ABI")
        _LIBPROC = library
    return _LIBPROC


def group_members(pgid):
    """Read native membership; never signal enumerated PIDs or reap descendants.

    Called only while our unreaped child pins pgid. Exited zombies cannot execute
    or retain file descriptors; their final reap belongs to their actual parent.
    This observes the owned process group, not descendants that escape its session.
    """
    members = []
    if sys.platform == "darwin":
        library = _darwin_proc()
        buffer = (ctypes.c_int * (GROUP_LIMIT + 1))()
        ctypes.set_errno(0)
        used = library.proc_listpids(2, pgid, buffer, ctypes.sizeof(buffer))  # PROC_PGRP_ONLY
        require(0 <= used < ctypes.sizeof(buffer) and used % ctypes.sizeof(ctypes.c_int) == 0,
                "native process-group list unavailable or exceeds bound")
        require(used != 0 or ctypes.get_errno() == 0,
                "native process-group list failed; empty output is not absence proof")
        for pid in buffer[:used // ctypes.sizeof(ctypes.c_int)]:
            if not pid:
                continue
            info = _BsdShortInfo()
            ctypes.set_errno(0)
            size = library.proc_pidinfo(pid, 13, 0, ctypes.byref(info), ctypes.sizeof(info))
            if size == 0 and ctypes.get_errno() in (errno.ESRCH, errno.ENOENT):
                continue
            require(size == ctypes.sizeof(info) and info.pid == pid,
                    "native member identity/status unavailable")
            require(info.pgid == pgid, "member escaped observed group before cleanup proof")
            members.append({"pid": pid, "state": "exited" if info.status == 5 else "live"})  # SZOMB
    else:
        scanned = 0
        with os.scandir("/proc") as entries:
            for entry in entries:
                if not entry.name.isdecimal():
                    continue
                scanned += 1
                require(scanned <= PROCESS_TABLE_LIMIT, "native process table exceeds observation bound")
                try:
                    with open(entry.path + "/stat", "rb") as source:
                        raw = source.read(4097)
                except (FileNotFoundError, ProcessLookupError):
                    continue
                require(len(raw) <= 4096, "native process stat exceeds observation bound")
                # comm can contain spaces and closing parentheses; fields after
                # its final ')' start at state (3), ppid (4), pgrp (5).
                fields = raw[raw.rfind(b")") + 2:].split()
                require(len(fields) >= 3, "malformed native process stat")
                if int(fields[2]) == pgid:
                    members.append({"pid": int(entry.name),
                                    "state": "exited" if fields[0] in (b"Z", b"X", b"x") else "live"})
                    require(len(members) <= GROUP_LIMIT, "native group exceeds observation bound")
    return sorted(members, key=lambda member: member["pid"])


class OwnedProcess:
    """Popen-shaped observations retain the waitable leader until cleanup.

    poll()/wait() return the observed exit without reaping. Only reap() consumes
    the child, after group signals and native membership observation are complete.
    No other caller may waitpid()/waitid() without WNOWAIT for this child.
    """
    def __init__(self, argv, **kwargs):
        require_process_observation()
        self._child = subprocess.Popen(argv, **kwargs)
        self.pid = self._child.pid
        self.stdout, self.stderr = self._child.stdout, self._child.stderr
        self._returncode = None
        self.reaped = False
        self.ownership_lost = False

    @property
    def returncode(self):
        return self._returncode

    def observe(self, stops=False):
        if self.reaped:
            return None
        options = os.WEXITED | os.WNOHANG | os.WNOWAIT
        if stops:
            options |= os.WSTOPPED
        try:
            event = os.waitid(os.P_PID, self.pid, options)
        except ChildProcessError:
            self.ownership_lost = True
            raise RuntimeError("owned leader was reaped outside cleanup; refusing numeric PID/group signals")
        if event is not None and event.si_pid:
            require(event.si_pid == self.pid, "unexpected child observation")
            if event.si_code == os.CLD_EXITED:
                self._returncode = event.si_status
            elif event.si_code in (os.CLD_KILLED, os.CLD_DUMPED):
                self._returncode = -event.si_status
            return event
        return None

    def observe_stop(self):
        return self.observe(stops=True)

    def poll(self):
        self.observe()
        return self.returncode

    def wait(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(str(self.pid), timeout)
            time.sleep(0.005)
        return self.returncode

    def send_signal(self, value):
        require(not self.reaped and not self.ownership_lost, "owned child is no longer signalable")
        if self.poll() is None:
            os.kill(self.pid, value)

    def kill(self):
        self.send_signal(signal.SIGKILL)

    def reap(self):
        if not self.reaped:
            require(not self.ownership_lost and self.poll() is not None, "leader is not waitably exited")
            observed = self.returncode
            status = self._child.wait(timeout=0)
            self.reaped = True
            require(status == observed, "reaped status differs from retained native exit")
        return self.returncode


class Job:
    def __init__(self, name, argv, root, env, timeout=TIMEOUT):
        self.name, self.argv, self.started = name, list(map(str, argv)), time.monotonic()
        self.timeout, self.output = timeout, {"stdout": bytearray(), "stderr": bytearray()}
        self.failure = None
        self.pipe_deadline = None
        self.cleanup = {"leader_reaped": False, "group_signaled_or_absent": False, "group_members_exited": False,
                        "output_eof": False}
        self.group_observation = None
        self.cleanup_attempted = False
        self.process = OwnedProcess(self.argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        start_new_session=True)

    def kill(self):
        if self.cleanup_attempted:
            return  # In particular, never signal a numeric PGID after reap.
        self.cleanup_attempted = True
        deadline = time.monotonic() + CLEANUP_TIMEOUT
        try:
            while time.monotonic() < deadline:
                require(not self.process.reaped and not self.process.ownership_lost,
                        "group signaling requires the retained unreaped leader")
                self.process.poll()  # WNOWAIT proves we still own this pinned PID.
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                    self.cleanup["group_signaled_or_absent"] = True
                except ProcessLookupError:
                    self.cleanup["group_signaled_or_absent"] = True
                except PermissionError:
                    pass
                if self.process.poll() is not None:
                    members = group_members(self.process.pid)
                    if all(member["state"] == "exited" for member in members):
                        if not members:
                            self.cleanup["group_signaled_or_absent"] = True
                        self.group_observation = {"method": "libproc" if sys.platform == "darwin" else "procfs",
                                                  "leader_retained_waitable": True, "members": members,
                                                  "scope": "owned process group; exited zombies may await their parent"}
                        self.cleanup["group_members_exited"] = True
                        break
                time.sleep(0.01)
        except (OSError, RuntimeError, AssertionError) as error:
            self.failure = self.failure or "process-cleanup"
            self.group_observation = {"error": str(error)}
        finally:
            # Direct leader signaling is safe only while this unreaped child is
            # still ours. Observation failure never permits an unowned fallback.
            try:
                if self.process.reaped:
                    self.cleanup["leader_reaped"] = True
                elif not self.process.ownership_lost:
                    self.process.kill()
                    self.process.wait(timeout=1)
                    self.process.reap()
                    self.cleanup["leader_reaped"] = True
            except (OSError, RuntimeError, AssertionError, subprocess.TimeoutExpired):
                self.failure = self.failure or "process-cleanup"
        if not all(self.cleanup[key] for key in ("leader_reaped", "group_signaled_or_absent", "group_members_exited")):
            self.failure = self.failure or "process-cleanup"
        if self.pipe_deadline is None:
            self.pipe_deadline = time.monotonic() + 2

    def result(self):
        return {"name": self.name, "argv": self.argv, "pid": self.process.pid,
                "exit": self.process.returncode, "failure": self.failure,
                "cleanup": dict(self.cleanup),
                "group_observation": self.group_observation,
                "elapsed_seconds": round(time.monotonic() - self.started, 6),
                **{key: bytes(value).decode("utf-8", "replace") for key, value in self.output.items()}}


def finish(jobs):
    """Drain all children concurrently with hard per-stream and process bounds."""
    require(0 < len(jobs) <= 16, "invalid process batch size")
    selector = selectors.DefaultSelector()
    try:
        for job in jobs:
            for key in ("stdout", "stderr"):
                stream = getattr(job.process, key)
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, (job, key))
        while selector.get_map():
            now = time.monotonic()
            for job in jobs:
                open_stream = any(event.data[0] is job for event in selector.get_map().values())
                if (job.process.poll() is None or open_stream) and now - job.started >= job.timeout and job.failure is None:
                    job.failure = "timeout"
                    job.kill()
                if open_stream and job.pipe_deadline is not None and now >= job.pipe_deadline:
                    job.failure = job.failure or "output-drain-timeout"
                    for event in list(selector.get_map().values()):
                        if event.data[0] is job:
                            selector.unregister(event.fileobj)
                            event.fileobj.close()
            for event, _ in selector.select(0.02):
                job, key = event.data
                block = os.read(event.fileobj.fileno(), 16 * 1024)
                if not block:
                    selector.unregister(event.fileobj)
                    event.fileobj.close()
                    if not any(item.data[0] is job for item in selector.get_map().values()):
                        job.cleanup["output_eof"] = True
                    continue
                room = OUTPUT_LIMIT - len(job.output[key])
                job.output[key].extend(block[:room])
                if len(block) > room:
                    if job.failure is None:
                        job.failure = "output-limit"
                        job.kill()
        for job in jobs:
            remaining = max(0.001, job.timeout - (time.monotonic() - job.started))
            try:
                job.process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                job.failure = "timeout"
                job.kill()
    finally:
        selector.close()
        for job in jobs:
            job.kill()
            for key in ("stdout", "stderr"):
                getattr(job.process, key).close()
    return [job.result() for job in jobs]


def success(row):
    require(row["failure"] is None and row["exit"] == 0, f"{row['name']} failed: {row}")
    if "cleanup" in row:
        require(all(row["cleanup"].values()), f"{row['name']} cleanup incomplete: {row}")


def check_append_deadline(row):
    # An Allow verdict can exit zero even when the audit write failed.
    require("audit append lock deadline reached" not in row["stderr"],
            f"{row['name']}: audit append lock deadline reached")


def append_success(row):
    check_append_deadline(row)
    success(row)
    require("tirith: audit:" not in row["stderr"] and "audit append failed" not in row["stderr"],
            f"append reported failure: {row['name']}: {row['stderr']}")


def check_rows(body, signed, count=None):
    require(body.endswith(b"\n"), "audit log has no final newline")
    rows = [json.loads(line) for line in body.splitlines()]
    if count is not None:
        require(len(rows) == count, f"expected {count} lines, got {len(rows)}")
    require(bool(rows), "empty audit log")
    for row in rows:
        if signed:
            require(len(base64.b64decode(row.get("sig", ""), validate=True)) == 64,
                    "signed audit line missing its signature")
        else:
            require("sig" not in row, "unexpected signed line in unsigned fixture")
    return rows


def verify_output(row, signed, count):
    success(row)
    require(f"OK ({count} lines," in row["stdout"], "unexpected verification count/result")
    require(f"head receipt OK (count {count})" in row["stdout"], "head not verified")
    expected = f"signing: enabled ({count} signed line(s))" if signed else "signing: not enabled"
    require(expected in row["stdout"], "unexpected verifier signing status")


def check_commands(rows, expected):
    commands = [row.get("command_redacted") for row in rows]
    require(len(commands) == len(expected) and sorted(commands) == sorted(expected),
            "missing, duplicated, or unexpected audit command records")


def check_held_records(body, signed, retained=None):
    expected = ["echo held-baseline"]
    if retained is not None:
        require(body.startswith(retained), "candidate changed the exact verified held-writer prefix")
        expected.append("echo held-candidate-after")
    rows = check_rows(body, signed, 1 + len(expected))
    require([row.get("command_redacted") for row in rows[1:]] == expected,
            "unexpected held-writer record order or command")
    identities = [row.get("event_id") for row in rows[1:]]
    require(all(isinstance(value, str) and value for value in identities)
            and len(set(identities)) == len(identities), "missing or duplicate held-writer event identity")
    return rows


class Case:
    def __init__(self, output, name, signed, binaries):
        self.root = Path(tempfile.mkdtemp(prefix=name + "-", dir=output)).resolve()
        self.env = isolated_env(self.root)
        self.name, self.signed, self.binaries = name, signed, binaries
        self.rows, self.observations, self.jobs = [], {}, []
        self.log = self.root / "data/tirith/log.jsonl"
        self.head = self.log.with_name(self.log.name + ".head")
        self.key = self.root / "config/tirith/audit-signing.key"
        if signed:
            self.key.parent.mkdir(mode=0o700)
            self.key.write_bytes(FIXTURE_SEED)
            self.key.chmod(0o600)
            self.key.with_suffix(".pub").write_bytes(FIXTURE_PUBLIC)
        save_json(self.root / "environment.json", self.env)

    def start(self, who, name, args):
        job = Job(name, [self.binaries[who], *args], self.root, self.env)
        self.jobs.append(job)
        return job

    def finish(self, jobs):
        result = finish(jobs)
        self.rows.extend(result)
        return result

    def run(self, who, name, args):
        return self.finish([self.start(who, name, args)])[0]

    def append(self, who, name):
        row = self.run(who, name, ["check", "--no-daemon", "--", "echo " + name])
        append_success(row)
        return row

    def snapshot(self):
        return {"log": sha(read_bytes(self.log)), "head": sha(read_bytes(self.head))}

    def rotate(self):
        row = self.run("candidate", "rotate", ["audit", "rotate", "--apply", "--json"])
        success(row)
        state = json.loads(row["stdout"])
        require(state["state"] == "completed", "rotation not completed")
        return state["operation_id"]

    def verify(self, expected):
        body = read_bytes(self.log)
        rows = check_rows(body, self.signed, expected)
        self.verify_native(len(rows))
        return rows

    def verify_native(self, count):
        for who in ("baseline", "candidate"):
            verify_output(self.run(who, who + "-verify", ["audit", "verify"]), self.signed, count)

    def retained(self, operation_id, original, original_head):
        directory = self.log.parent / "audit-segments" / operation_id
        require(stat.S_ISDIR(directory.parent.lstat().st_mode) and stat.S_ISDIR(directory.lstat().st_mode),
                "archive directory is not a native directory")
        manifest = json.loads(read_bytes(directory / "manifest.json"))
        require(manifest["operation_id"] == operation_id, "archive operation mismatch")
        require(manifest["schema_version"] == 1, "unsupported archive manifest")
        chunks = []
        total = 0
        require(0 < len(manifest["chunks"]) <= 32, "invalid chunk count")
        for index, chunk in enumerate(manifest["chunks"]):
            body = read_bytes(directory / f"{index:04}.chunk")
            require(0 < len(body) == chunk["bytes"] and sha(body) == chunk["sha256"], "chunk digest mismatch")
            total += len(body)
            require(total <= len(original), "archive exceeds the exact original byte bound")
            chunks.append(body)
        archive = b"".join(chunks)
        require(archive == original, "archive differs from exact original log bytes")
        require(len(archive) == manifest["bytes"] and sha(archive) == manifest["sha256"],
                "archive manifest mismatch")
        require(read_bytes(directory / "original.head") == original_head, "original head changed")
        require(sha(original_head) == manifest["original_head_sha256"], "original head digest mismatch")
        checkpoint = read_bytes(directory / "checkpoint.json")
        require(sha(checkpoint) == manifest["checkpoint_sha256"], "checkpoint digest mismatch")
        require(json.loads(checkpoint)["operation_id"] == operation_id, "checkpoint operation mismatch")
        return manifest, archive

    def archive(self, operation_id, original, original_head):
        manifest, archive = self.retained(operation_id, original, original_head)
        active = check_rows(read_bytes(self.log), self.signed)[0]
        require(active["entry_type"] == "audit_rotation" and active["checkpoint_id"] == operation_id,
                "new genesis is not tied to rotation")
        require(active["archived_log_sha256"] == sha(original), "genesis archive digest mismatch")
        require(active["checkpoint_sha256"] == manifest["checkpoint_sha256"], "genesis checkpoint mismatch")
        require(active["archived_lines"] == len(original.splitlines()), "genesis archived count mismatch")
        # Native verification of the retained original under BOTH clients, using a
        # copy of the exact original head in a disposable verification subdirectory.
        verify_dir = self.root / "retained-verification"
        verify_dir.mkdir(mode=0o700)
        (verify_dir / "tirith").mkdir(mode=0o700)
        copied = verify_dir / "tirith/log.jsonl"
        copied.write_bytes(archive)
        copied.chmod(0o600)
        copied.with_name("log.jsonl.head").write_bytes(original_head)
        for who in ("baseline", "candidate"):
            env = dict(self.env, XDG_DATA_HOME=str(verify_dir))
            job = Job(who + "-archive-verify", [self.binaries[who], "audit", "verify"], self.root, env)
            self.jobs.append(job)
            row = self.finish([job])[0]
            verify_output(row, self.signed, len(archive.splitlines()))
        return manifest

    def complete(self, procedure):
        result = {"name": self.name, "signed": self.signed, "root": str(self.root), "passed": False}
        try:
            procedure(self)
            result["passed"] = True
        except Exception as error:
            result["error"] = f"{type(error).__name__}: {error}"
        finally:
            try:
                for job in self.jobs:
                    if getattr(job, "cleanup_attempted", False) is not True:
                        job.kill()
                    if job.failure is not None:
                        result["passed"] = False
            finally:
                self.key.unlink(missing_ok=True)
            result.update(rows=self.rows, observations=self.observations,
                          fixture_private_key_removed=not self.key.exists())
            save_json(self.root / "case.json", result)
        return result


def sequential(case):
    case.append("baseline", "baseline-before")
    case.append("candidate", "candidate-before")
    check_commands(case.verify(2), ["echo baseline-before", "echo candidate-before"])
    original, original_head = read_bytes(case.log), read_bytes(case.head)
    before = (case.log.stat().st_dev, case.log.stat().st_ino)
    operation = case.rotate()
    after = (case.log.stat().st_dev, case.log.stat().st_ino)
    require(before == after, "rotation replaced the active inode")
    case.observations.update(operation_id=operation, identity_before=before, identity_after=after)
    case.archive(operation, original, original_head)
    case.append("baseline", "baseline-after")
    case.append("candidate", "candidate-after")
    check_commands(case.verify(3)[1:], ["echo baseline-after", "echo candidate-after"])
    snapshot = case.snapshot()
    row = case.run("candidate", "undo-after-append", ["policy", "operation", operation, "--action", "undo"])
    require(row["failure"] is None and row["exit"] != 0 and "later audit records" in row["stderr"],
            "undo after append did not refuse precisely")
    require(case.snapshot() == snapshot, "refused undo changed active bytes")
    if case.signed:
        case.key.unlink()
        row = case.run("candidate", "missing-key-rotate", ["audit", "rotate", "--apply", "--json"])
        require(row["failure"] is None and row["exit"] != 0 and "signing key unavailable" in row["stderr"],
                "missing-key rotation did not refuse")
        require(case.snapshot() == snapshot, "refused missing-key rotation changed active bytes")
        for who in ("baseline", "candidate"):
            row = case.run(who, who + "-missing-key", ["check", "--no-daemon", "--", "echo missing-key"])
            success(row)  # Allow verdict must survive an audit-storage failure.
            require("signing key unavailable" in row["stderr"], "missing append failure diagnostic")
            if who == "candidate":
                require("audit append failed" in row["stderr"], "candidate did not visibly report audit failure")
            require(case.snapshot() == snapshot, "missing-key writer changed active bytes")
        case.verify(3)


def concurrent(case):
    case.append("baseline", "concurrent-seed")
    # Deliberate overlapping native clients. Rotation takes place between two
    # mixed bursts; this case does not claim deterministic overlap with truncation.
    for round_number in range(2):
        jobs = [case.start(who, f"{who}-burst-{round_number}-{index}",
                           ["check", "--no-daemon", "--", f"echo {who}-burst-{round_number}-{index}"])
                for index in range(3) for who in ("baseline", "candidate")]
        for row in case.finish(jobs):
            append_success(row)
        if round_number == 0:
            check_commands(case.verify(7), ["echo concurrent-seed"] + [
                f"echo {who}-burst-0-{index}" for index in range(3) for who in ("baseline", "candidate")])
            original, original_head = read_bytes(case.log), read_bytes(case.head)
            identity = (case.log.stat().st_dev, case.log.stat().st_ino)
            operation = case.rotate()
            require(identity == (case.log.stat().st_dev, case.log.stat().st_ino), "active inode changed")
            case.archive(operation, original, original_head)
        else:
            rows = case.verify(7)
            check_commands(rows[1:], [f"echo {who}-burst-1-{index}"
                                     for index in range(3) for who in ("baseline", "candidate")])
    case.observations["scope"] = "six overlapping native appends before and after rotation; no forced truncation overlap"


def observed_open(job, identity, *, append):
    """Find the owned process's actual descriptor, not just a matching pathname."""
    pid = job.process.pid
    if sys.platform == "darwin":
        # A subprocess per observation would consume the legacy append deadline.
        library = _darwin_proc()
        entries = (_FdInfo * (GROUP_LIMIT + 1))()
        used = library.proc_pidinfo(pid, 1, 0, entries, ctypes.sizeof(entries))  # PROC_PIDLISTFDS
        if not used and job.process.poll() is not None:
            return None
        require(0 < used < ctypes.sizeof(entries) and used % ctypes.sizeof(_FdInfo) == 0,
                "Darwin descriptor list unavailable or exceeds bound")
        info = _VnodeFdInfo()
        for index in range(used // ctypes.sizeof(_FdInfo)):
            entry = entries[index]
            if entry.kind != 1:  # PROX_FDTYPE_VNODE
                continue
            ctypes.set_errno(0)
            size = library.proc_pidfdinfo(pid, entry.fd, 1, ctypes.byref(info), ctypes.sizeof(info))
            if not size and ctypes.get_errno() in (errno.EBADF, errno.ENOENT, errno.ESRCH):
                continue  # A transient fd closed between enumeration and inspection.
            require(size == ctypes.sizeof(info), "Darwin vnode descriptor unavailable")
            if ((info.dev, info.ino) == identity and bool(info.flags & os.O_APPEND) == append
                    and (append or info.flags & os.O_RDWR)):
                return entry.fd
    elif sys.platform.startswith("linux"):
        process = Path("/proc") / str(pid)
        with os.scandir(process / "fd") as entries:
            for index, entry in enumerate(entries):
                require(index < GROUP_LIMIT, "native descriptor list exceeds bound")
                try:
                    target = entry.stat()
                    if (target.st_dev, target.st_ino) != identity:
                        continue
                    fields = read_bytes(process / "fdinfo" / entry.name).splitlines()
                except (FileNotFoundError, ProcessLookupError):
                    continue
                if append:
                    matched = any(line.startswith(b"flags:") and int(line.split()[1], 8) & os.O_APPEND
                                  for line in fields)
                else:
                    matched = any(line.startswith(b"lock:") and line.split()[2:6] ==
                                  [b"FLOCK", b"ADVISORY", b"WRITE", str(pid).encode()]
                                  for line in fields)
                if matched:
                    return int(entry.name)
    else:
        raise RuntimeError("held-writer qualification requires native macOS or Linux")
    return None


def darwin_log_fds(output, log, probe_fd, rotator_pid, rotator_fd):
    """Parse a path-only lsof census. The in-place lease duplicates the rotator fd."""
    openers = {os.getpid(): [], rotator_pid: []}
    current = None
    fields = iter(output.splitlines())
    for field in fields:
        if field.startswith("p") and field[1:].isdecimal():
            current = openers.get(int(field[1:]))
            require(current is not None, "unconfirmed lock ownership: another process has the active log open")
        else:
            require(current is not None and field.startswith("f") and field[1:].isdecimal()
                    and next(fields, None) == "n" + str(log), "incomplete active log descriptor census")
            current.append(int(field[1:]))
    require(openers[os.getpid()] == [probe_fd] and rotator_fd in openers[rotator_pid],
            "unconfirmed lock ownership: unexpected probe or stopped rotator descriptors")
    return openers[rotator_pid]


class RotationProbe:
    """One prepared operation, on the inode retained since before preparation."""
    def __init__(self, case, operation, handle):
        self.case, self.operation, self.handle = case, operation, handle
        info = os.fstat(handle.fileno())
        self.identity = (info.st_dev, info.st_ino)
        self.original, self.head = read_bytes(case.log), read_bytes(case.head)
        self.journal = case.root / "state/tirith/operations" / (operation + ".json")
        self.marker = case.log.parent / "audit-segments" / operation / "manifest.json"

    def plan(self, state, action, step_state):
        journal = json.loads(read_bytes(self.journal))
        require(journal["operation_id"] == self.operation and journal["kind"] == "rotate-audit"
                and len(journal["steps"]) == 1, "unexpected held rotation journal")
        step = journal["steps"][0]
        require(journal["state"] == state and journal["active_action"] == action
                and step["state"] == step_state and step["target"] == str(self.case.log),
                f"expected {step_state} rotation of the active log")
        return step["edit"]["AuditRotation"]

    def prepared(self):
        import fcntl
        require(not os.path.lexists(self.marker.parent), "archive present before rotation apply")
        self.preimage = self.plan("planned", None, "pending")
        require(self.preimage["operation_id"] == self.operation
                and self.preimage["log_identity"] == list(self.identity)
                and self.preimage["original_sha256"] == sha(self.original)
                and self.preimage["original_head"] == list(self.head), "prepared rotation preimage mismatch")
        checkpoint = self.preimage["checkpoint"]
        require(isinstance(checkpoint, list) and 0 < len(checkpoint) <= 64 * 1024, "invalid planned checkpoint")
        self.checkpoint_sha256 = sha(bytes(checkpoint))
        self.check_original()
        try:
            fcntl.flock(self.handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise AssertionError("active log already locked before rotation apply") from error
        fcntl.flock(self.handle, fcntl.LOCK_UN)
        self.case.observations["unlocked_before_apply"] = True

    def check_original(self):
        current = self.case.log.lstat()
        require((current.st_dev, current.st_ino) == self.identity, "active log inode changed before resume")
        require(current.st_nlink == 1 and current.st_uid == os.geteuid() and not current.st_mode & 0o077,
                "active log is not a private single-link fixture")
        require(read_bytes(self.case.log) == self.original, "original audit records changed before resume")
        require(read_bytes(self.case.head) == self.head, "original audit head changed before resume")

    def window(self):
        import fcntl
        require(os.path.lexists(self.marker), "rotation archive manifest missing")
        require(self.plan("running", "apply", "applying") == self.preimage, "rotation plan changed")
        manifest, _ = self.case.retained(self.operation, self.original, self.head)
        require(manifest["checkpoint_sha256"] == self.checkpoint_sha256, "archive differs from planned checkpoint")
        self.check_original()
        # A shared probe only conflicts with an exclusive owner, not another reader.
        try:
            fcntl.flock(self.handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return manifest
        fcntl.flock(self.handle, fcntl.LOCK_UN)
        raise AssertionError("final pre-truncation lock is not held exclusively")

    def _manifest_generation(self):
        info = self.marker.lstat()
        require(stat.S_ISREG(info.st_mode), "rotation archive manifest is not a regular file")
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def stop_owner(self, rotator):
        # ensure_archive atomically publishes the manifest last, but does not
        # wait for us before changing the head. Stop on publication, not after
        # reading the archive. The marker alone never admits a writer.
        deadline = time.monotonic() + 5
        while True:
            try:
                published = self._manifest_generation()
                break
            except FileNotFoundError:
                require(rotator.process.poll() is None, "rotator exited before publishing archive manifest")
                require(time.monotonic() < deadline, "rotation archive manifest publication deadline reached")
                # No rendezvous in the release binary. Yield without sleeping
                # for a fixed interval that could span the entire lock window.
                time.sleep(0)
        require(time.monotonic() < deadline, "missed completed archive observation window")
        rotator.process.send_signal(signal.SIGSTOP)
        stop_deadline = time.monotonic() + 1
        while True:
            event = rotator.process.observe_stop()
            require(time.monotonic() < stop_deadline, "rotator stop not observed")
            if event is not None:
                break
            time.sleep(0.001)
        require(event.si_code == os.CLD_STOPPED and event.si_status == signal.SIGSTOP,
                "rotator exited before stop observation")
        # Both full window checks bracket lock attribution while stopped. If
        # publication of the barrier won the race, even the first must fail.
        self.manifest = self.window()
        require(time.monotonic() < deadline, "missed completed archive observation window")
        fd = observed_open(rotator, self.identity, append=False)
        require(fd is not None, "stopped rotator lacks the active lock descriptor")
        if sys.platform == "darwin":
            # Darwin lsof does not reliably report flock mode. Do not filter by
            # PID or fd: a second opener would invalidate the ownership inference.
            observer = Job(rotator.name + "-open-fd", ["/usr/sbin/lsof", "-nP", "-F", "pfn",
                           "--", str(self.case.log)], self.case.root, self.case.env, timeout=3)
            self.case.jobs.append(observer)
            row = self.case.finish([observer])[0]
            success(row)
            require(not row["stderr"], "unconfirmed lock ownership: incomplete lsof observation")
            fds = darwin_log_fds(row["stdout"], self.case.log, self.handle.fileno(), rotator.process.pid, fd)
            witness = {"method": "libproc inode + path-scoped lsof census between exclusive-lock probes",
                       "scope": "inferred from sole visible non-probe opener of fresh private log; not a kernel owner report",
                       "rotator_fds": fds, "probe_fd": self.handle.fileno()}
        else:
            witness = {"method": "procfs fdinfo FLOCK ADVISORY WRITE for stopped PID and inode"}
        require(self.window() == self.manifest and self._manifest_generation() == published,
                "archive changed while stopping rotator")
        self.owner = (rotator.process.pid, fd)
        self.case.observations.update(operation_id=self.operation, identity_before=self.identity,
                                      completed_archive_before_stop=True, archive_sha256=self.manifest["sha256"],
                                      checkpoint_sha256=self.checkpoint_sha256, stopped_rotator_fd=fd,
                                      stopped_rotator_pid=rotator.process.pid, lock_witness=witness,
                                      stopped_rotator_still_owns_lock=True)

    def admit_writer(self, rotator, writer):
        deadline = time.monotonic() + 3
        while True:
            require(writer.process.poll() is None, "legacy writer exited before descriptor observation")
            fd = observed_open(writer, self.identity, append=True)
            require(time.monotonic() < deadline, "legacy active append fd observation deadline reached")
            if fd is not None:
                break
            time.sleep(0.001)
        require(self.window() == self.manifest, "archive changed while legacy writer opened log")
        require(rotator.process.poll() is None and writer.process.poll() is None
                and (rotator.process.pid, observed_open(rotator, self.identity, append=False)) == self.owner
                and observed_open(writer, self.identity, append=True) == fd,
                "lost stopped rotator or legacy append fd before resume")
        self.case.observations.update(legacy_fd_open_before_truncation=True, legacy_append_fd=fd,
                                      fd_observation="libproc" if sys.platform == "darwin" else "procfs",
                                      original_bytes_intact_while_legacy_open=True,
                                      original_head_intact_while_legacy_open=True)


    def schedule(self):
        case = self.case
        rotator = case.start("candidate", "held-apply",
                             ["policy", "operation", self.operation, "--action", "apply", "--json"])
        jobs = [rotator]
        resumed = False
        try:
            self.stop_owner(rotator)
            writer = case.start("baseline", "held-baseline", ["check", "--no-daemon", "--", "echo held-baseline"])
            jobs.append(writer)
            self.admit_writer(rotator, writer)
            case.observations["resume_monotonic"] = time.monotonic()
            rotator.process.send_signal(signal.SIGCONT)
            resumed = True
            return jobs
        finally:
            if not resumed:
                # Releasing the lock first would let a waiting writer change the
                # failed schedule's original log and head during group cleanup.
                case.observations["schedule_error"] = str(sys.exc_info()[1])
                try:
                    if len(jobs) == 2:
                        writer.kill()
                        stopped = (writer.process.reaped and writer.cleanup["leader_reaped"]
                                   and writer.cleanup["group_members_exited"])
                        case.observations["writer_reaped_before_rotator_cleanup"] = stopped
                        require(stopped, "legacy writer termination unconfirmed before rotator cleanup")
                finally:
                    rotator.kill()
                    failed = case.finish(jobs)
                    if len(failed) == 2:
                        if failed[1]["exit"] == 0:
                            append_success(failed[1])
                        else:
                            check_append_deadline(failed[1])

    def verified_segment(self, retained=None):
        body = read_bytes(self.case.log)
        rows = check_held_records(body, self.case.signed, retained)
        self.case.verify_native(len(rows))
        current = self.case.log.lstat()
        require(self.identity == (current.st_dev, current.st_ino), "held append replaced active inode")
        require(read_bytes(self.case.log) == body, "held segment changed during native verification")
        return body


def held_writer(case):
    case.append("baseline", "held-seed")
    operation = str(uuid.uuid4())
    with case.log.open("rb") as handle:
        probe = RotationProbe(case, operation, handle)
        check_commands(check_rows(probe.original, case.signed, 1), ["echo held-seed"])
        success(case.run("candidate", "prepare-held-rotation", ["audit", "rotate", "--operation-id", operation, "--json"]))
        probe.prepared()
        jobs = probe.schedule()
    rotation, append = case.finish(jobs)
    append_success(append)
    success(rotation)
    state = json.loads(rotation["stdout"])
    require(state["state"] == "completed" and state["operation_id"] == operation, "held rotation not completed")
    after = case.log.lstat()
    require(probe.identity == (after.st_dev, after.st_ino), "held rotation replaced inode")
    case.observations["identity_after"] = probe.identity
    require(case.archive(operation, probe.original, probe.head) == probe.manifest, "archive changed after resume")
    retained = probe.verified_segment()
    case.append("candidate", "held-candidate-after")
    probe.verified_segment(retained)
    case.observations["verified_held_prefix_sha256"] = sha(retained)
    case.observations["scope"] = "native rotator stopped with completed archive and exclusive pre-truncation lock; legacy append fd on original inode; resumed unchanged rotator; exact original archive; legacy append in new segment"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for who in ("baseline", "candidate"):
        parser.add_argument("--" + who, type=Path, required=True)
        parser.add_argument("--" + who + "-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True, help="new evidence directory (must not exist)")
    parser.add_argument("--held-writer", action="store_true", help="require observed already-open native legacy writer case")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    require(os.name == "posix", "this runner does not certify native Windows")
    require_process_observation()
    pinned, binaries = {}, {}
    for who in ("baseline", "candidate"):
        path = getattr(args, who).absolute()
        expected = getattr(args, who + "_sha256")
        require(len(expected) == 64 and all(c in "0123456789abcdef" for c in expected), "invalid SHA-256 pin")
        actual = file_sha(path)
        require(actual == expected, f"{who} input SHA-256 mismatch")
        binaries[who], pinned[who] = path, {"path": str(path), "sha256": actual, "bytes": path.stat().st_size}
    require(pinned["baseline"]["sha256"] != pinned["candidate"]["sha256"],
            "mixed-version qualification requires distinct executable bytes")
    output = args.output.absolute()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    os.umask(0o077)
    report = {"schema_version": 1, "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "host": {"system": platform.system(), "release": platform.release(), "machine": platform.machine()},
              "inputs": pinned, "runner_sha256": file_sha(Path(__file__).absolute()), "cases": [],
              "scope": "native supplied executables only; hash identity is not vendor signature verification",
              "not_certified": ["native Windows locking/ACLs", "durable-boundary crash injection",
                                "modified archives", "full/read-only storage", "all historic versions",
                                "global or repository policy outside fresh operator roots"],
              "fixture_key": "public RFC 8032 section 7.1 test vector 1; private fixture files removed at case end"}
    if not args.held_writer:
        report["not_certified"].append("legacy descriptor held across truncation (enable --held-writer)")
    try:
        for signed in (False, True):
            suffix = "signed" if signed else "unsigned"
            for name, procedure in [("sequential", sequential), ("concurrent", concurrent)] + (
                    [("held-writer", held_writer)] if args.held_writer else []):
                case = Case(output, name + "-" + suffix, signed, binaries)
                report["cases"].append(case.complete(procedure))
        report["inputs_unchanged"] = all(file_sha(binaries[who]) == pinned[who]["sha256"] for who in binaries)
        report["passed"] = report["inputs_unchanged"] and all(case["passed"] for case in report["cases"])
    finally:
        report["finished_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        save_json(output / "report.json", report)
        artifacts = {str(path.relative_to(output)): {"sha256": file_sha(path), "bytes": path.stat().st_size}
                     for path in sorted(output.rglob("*")) if path.is_file()}
        save_json(output / "artifacts.json", artifacts)
    print(json.dumps({"passed": report["passed"], "report": str(output / "report.json"),
                      "cases": [{"name": c["name"], "passed": c["passed"], "error": c.get("error")}
                                for c in report["cases"]]}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"qualification runner: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(2)
