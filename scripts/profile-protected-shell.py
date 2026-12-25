#!/usr/bin/env python3
"""Offline zsh v3 stage diagnostic, not a PTY latency or release measurement.

Supply absolute --candidate and --candidate-hooks (its materialized lib directory).
An isolated interactive zsh runs a scripted foreground chain, never evaluates the
checked bytes, and never receives user input. Use measure-shell-latency.py for
editor delivery. --framing selects the scripted line's real helper calls, not
the editor's implementation. Inert helper controls never authorize a receipt.
"""

from collections import Counter
from contextlib import ExitStack, contextmanager
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import selectors
import stat
import sys
import tempfile
import time

SPEC = importlib.util.spec_from_file_location("latency", Path(__file__).with_name("measure-shell-latency.py"))
LATENCY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LATENCY)
CERT = LATENCY.CERT
require = LATENCY.require
ZSH = Path("/bin/zsh")
FRAME = b"TIRITH_EXECUTION_RECEIPT=" + b"a" * 64 + b"\n"
LINE_MODES = ("wc_pair", "wc_single", "zsh_calls")
# The two capture handoffs and the removal of one line. zsh_calls creates both
# files in one step, as the hook does, and starts no program for any of them.
HELPER_STAGES = ("mktemp_err", "mktemp_out", "rm")
ZSH_STAGES = ("create_pair", "pair_handoff", "zsh_rm")
CONTROLS = (*LINE_MODES, "env_wc")
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

# The observer starts its monotonic clock just before releasing the child
# and stops on the next fixed marker, not on a poll
# interval. No trap, xtrace, replacement executable or command substitution
# around either security decision. Keep the session in its owned process group.
SESSION = r'''
unsetopt monitor xtrace allexport
umask 077
source "$TIRITH_CERTIFY_HOOK_DIR/zsh-hook.zsh" --tirith-executable "$TIRITH_CERTIFY_BINARY" || exit 10
[[ -o interactive && $TIRITH_STATUS == blocks && $_TIRITH_RECEIPT_PROTOCOL == 3 &&
   $_TIRITH_RECEIPT_SHELL_PID == $$ && $_TIRITH_BIN == "$TIRITH_CERTIFY_BINARY" &&
   $_TIRITH_MKTEMP_BIN == /usr/bin/mktemp && $_TIRITH_RM_BIN == /bin/rm &&
   $_TIRITH_WC_BIN == /usr/bin/wc ]] || exit 11
[[ $1 == wc_pair || $1 == wc_single || $1 == zsh_calls ]] || exit 11
if [[ $1 == zsh_calls ]]; then
  [[ $_TIRITH_V3_BUILTINS == 1 ]] || exit 11
else
  _TIRITH_V3_BUILTINS=0
fi
'''

# Only fixed markers go to stdout. mktemp without a template need not use
# TMPDIR. Send one bounded record on a private FIFO between timing windows;
# the next gate stays closed while the observer pins the exact inode.
CHANNELS = r'''
exec 8<./gate || exit 12
zmodload -F zsh/stat b:zstat || exit 12
mark() {
  builtin print -rn -- "$1" || exit 13
  IFS= builtin read -r request <&8 || exit 14
}
capture_mark() {
  if builtin print -rn -- "$1"; then
    local -A info
    local record
    zstat -L -H info "$2" || {
      _tirith_v3_remove_capture_files "$2"
      exit 29
    }
    record="${info[device]}:${info[inode]}:$2"
    if (( ${#record} < 512 )) && builtin print -r -- "$record" >./names; then
      mark named
      return
    fi
  fi
  _tirith_v3_remove_capture_files "$2" || exit 23
  exit 29
}
'''

FRAMING = r'''
counts() {
  local result
  local -a fields
  if [[ $1 == zsh_calls ]]; then
    if _tirith_v3_counts_match "$outfile" 1 90; then
      lines=1 bytes=90
    elif _tirith_v3_counts_match "$outfile" 0 0; then
      lines=0 bytes=0
    else
      exit 27
    fi
  elif [[ $1 == wc_pair ]]; then
    bytes=$(LC_ALL=C command "$_TIRITH_WC_BIN" -c <"$outfile" 2>/dev/null) || exit 15
    bytes="${bytes//[[:space:]]/}"
    lines=$(LC_ALL=C command "$_TIRITH_WC_BIN" -l <"$outfile" 2>/dev/null) || exit 16
    lines="${lines//[[:space:]]/}"
  else
    if [[ $1 == env_wc ]]; then
      result=$(command /usr/bin/env LC_ALL=C "$_TIRITH_WC_BIN" -lc <"$outfile") || exit 25
    elif [[ $1 == wc_single ]]; then
      result=$(LC_ALL=C command "$_TIRITH_WC_BIN" -lc <"$outfile") || exit 26
    else
      exit 28
    fi
    fields=(${=result})
    [[ ${#fields} == 2 && $fields[1] == <-> && $fields[2] == <-> ]] || exit 27
    lines=$fields[1] bytes=$fields[2]
  fi
}
frame() {
  local prefix="${1:-TIRITH_EXECUTION_RECEIPT}=" line
  IFS= builtin read -r line <"$outfile" || exit 17
  token="${line#${prefix}}"
  [[ $bytes == $((${#prefix} + 65)) && $lines == 1 && ${#token} == 64 &&
     $token != *[^0-9a-f]* && $line == "$prefix$token" ]] || exit 18
}
'''

LINE = r'''
measure_line() {
  local kind=$1 buf="printf profile$2" receipt_cwd=$PWD comment_reading
  local errfile outfile bytes lines token output rc
  if [[ $kind == block ]]; then
    buf="printf 'echo TL %s.\\n' fill$2 | sh"
  fi
  _tirith_comment_reading
  mark begin
  mark signal
  if [[ $3 == zsh_calls ]]; then
    _tirith_v3_new_capture_file errfile outfile || exit 19
    capture_mark create_pair "$errfile"
    capture_mark pair_handoff "$outfile"
  else
    errfile="$(_tirith_v3_new_capture_file)" || exit 19
    capture_mark mktemp_err "$errfile"
    outfile="$(_tirith_v3_new_capture_file)" || exit 20
    capture_mark mktemp_out "$outfile"
  fi
  _TIRITH_HOOK=1 _TIRITH_RECEIPT_COMMIT="${one_start:-0}" _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
    _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
    _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
    _TIRITH_INTERACTIVE_COMMENTS="$comment_reading" \
    command "$_TIRITH_BIN" check --approval-check --non-interactive --interactive --shell posix \
    --execution-receipt zsh -- "$buf" >"$outfile" 2>"$errfile"
  rc=$?
  mark check
  output=$(<"$errfile")
  counts "$3"
  if [[ $kind == block ]]; then
    [[ $rc == 1 && $bytes == 0 && $lines == 0 && $output == *BLOCKED* ]] || exit 21
  else
    [[ $rc == 0 ]] || exit 22
    if [[ ${one_start:-0} == 1 ]]; then frame TIRITH_COMMITTED_RECEIPT; else frame; fi
  fi
  mark "${3}_frame"
  _tirith_v3_remove_capture_files "$outfile" "$errfile" || exit 23
  if [[ $3 == zsh_calls ]]; then mark zsh_rm; else mark rm; fi
  if [[ $kind == allow && ${one_start:-0} == 0 ]]; then
    _tirith_receipt_call consume "$token" "$receipt_cwd" "$buf" || exit 24
  fi
}
'''

HELPERS = r'''
helper_only() {
  local outfile=./inert.frame bytes lines token
  counts "$1"
  frame
}
'''

DRIVER = SESSION + CHANNELS + FRAMING + LINE + HELPERS + r'''
integer serial=0
while true; do
  mark ready
  case $request in
    allow|block) measure_line "$request" "$((++serial))" "$1" ;;
    wc_pair|wc_single|zsh_calls|env_wc) helper_only "$request" ;;
    finish) exit 0 ;;
    *) exit 28 ;;
  esac
done
'''


def private_stat(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.geteuid() and info.st_nlink == 1 and info.st_size <= limit,
            "invalid private fixture file")
    return info


def private_bytes(path, limit, pinned=None):
    info = private_stat(path, limit)
    fd = os.open(path, READ_FLAGS) if pinned is None else pinned
    try:
        require(os.path.samestat(info, os.fstat(fd)), "private file identity changed")
        data = os.pread(fd, info.st_size + 1, 0)
        after = os.fstat(fd)
        require(len(data) == info.st_size == after.st_size and info.st_ctime_ns == after.st_ctime_ns,
                "fixture changed during observation")
        return data
    finally:
        if pinned is None:
            os.close(fd)


def remove_owned(path, fd):
    # Failure path only, after stopping the group. Never remove a replacement.
    info = os.fstat(fd)
    if info.st_nlink:
        require(os.path.samestat(info, path.lstat()), "capture replaced before cleanup")
        path.unlink()
        require(not os.fstat(fd).st_nlink, "capture still linked after cleanup")


class Captures:
    def __init__(self, channel):
        self.channel = channel
        self.files = {}
        self.cleanup = ExitStack()

    def receive(self):
        try:
            data = os.read(self.channel, 513)
        except BlockingIOError:
            return None
        match = re.fullmatch(rb"([0-9]{1,20}):([0-9]{1,20}):(/[^\0\r\n]+)\n", data)
        require(len(data) <= 512 and match, "invalid capture handoff")
        path = Path(os.fsdecode(match[3]))
        require(".." not in path.parts and path not in self.files and len(self.files) < 2,
                "unexpected capture name")
        info = private_stat(path, 0)
        require((info.st_dev, info.st_ino) == (int(match[1]), int(match[2])), "wrong capture identity")
        fd = os.open(path, READ_FLAGS)
        self.cleanup.callback(os.close, fd)
        require(os.path.samestat(info, os.fstat(fd)), "capture replaced during handoff")
        self.cleanup.callback(remove_owned, path, fd)
        self.files[path] = fd
        return path

    def take(self, clock, marker):
        elapsed = clock.step(marker)
        clock.expect("named")
        path = self.receive()
        require(path is not None, "missing capture handoff")
        return elapsed, path

    def read(self, path, limit):
        return private_bytes(path, limit, self.files[path])

    def removed(self):
        for path, fd in self.files.items():
            require(not os.fstat(fd).st_nlink and not os.path.lexists(path), "incomplete capture cleanup")
        self.cleanup.close()
        self.files.clear()

    def close(self):
        try:
            # An interrupted marker may leave one complete, unclaimed record.
            self.receive()
        finally:
            self.cleanup.close()


def inspect_frame(stdout, stderr, blocked, committed=False):
    require(b"_RECEIPT=" not in stderr, "receipt on wrong stream")
    if blocked:
        require(not stdout and b"BLOCKED" in stderr, "missing refusal or unexpected stdout")
        return None
    kind = b"COMMITTED" if committed else b"EXECUTION"
    match = re.fullmatch(rb"TIRITH_" + kind + rb"_RECEIPT=([0-9a-f]{64})\n", stdout)
    require(match, "invalid receipt bytes")
    return hashlib.sha256(match[1]).hexdigest()


class Clock:
    def __init__(self, job, gate, selector):
        self.gate = gate
        self.selector = selector
        self.stream = job.process.stdout.fileno()
        selector.register(self.stream, selectors.EVENT_READ)
        self.deadline = job.started + job.timeout
        try:
            self.expect("ready")
        except LATENCY.Refused as error:
            raise LATENCY.Refused("protected shell did not complete startup") from error

    def expect(self, marker):
        remaining = marker.encode("ascii")
        while remaining:
            timeout = min(15, self.deadline - time.monotonic())
            require(timeout > 0 and self.selector.select(timeout), "timeout awaiting " + marker)
            chunk = os.read(self.stream, len(remaining))
            require(chunk and remaining.startswith(chunk), "missing or invalid marker: " + marker)
            remaining = remaining[len(chunk):]

    def release(self, request):
        payload = (request + "\n").encode("ascii")
        require(os.write(self.gate, payload) == len(payload), "incomplete clock signal")

    def step(self, marker, request="go"):
        start = time.monotonic_ns()
        self.release(request)
        self.expect(marker)
        return LATENCY.duration(time.monotonic_ns() - start)


def _command(serial, blocked):
    # The audit preview must distinguish every sample. An assignment inside
    # this quoted format can redact the trailing fill number along with it.
    return rf"printf 'echo TL %s.\n' fill{serial} | sh" if blocked else f"printf profile{serial}"


def _pressure(directory, session, expected):
    records = {}
    for path in directory.glob("*.json"):
        raw = private_bytes(path, 65536)
        record = json.loads(raw)
        if record["state"]["status"] != "discarded":
            continue
        require(record["session_id"] == session and record["action"] == "block"
                and record["channel"] == "zsh" and record["interactive"] is True
                and record["bypass_honored"] is False and path.with_suffix(".lock").is_file(),
                "wrong refusal evidence")
        digest = record["command_sha256"]
        require(digest in expected and digest not in records, "wrong refusal command")
        records[digest] = (path, hashlib.sha256(raw).digest())
    require(records.keys() == expected, "wrong retained pressure")
    return records


def measure(clock, captures, root, pid, samples, retained, framing, one_start=False):
    directory = root / "state/tirith/sessions/execution-receipts"
    capability, = directory.glob("*.capability")
    registration = json.loads(private_bytes(capability, 16384))
    session = registration["session_id"]
    require(session and registration["shell_pid"] == pid, "wrong registered parent")
    serial = 0
    refusals = set()
    frame_stage = framing + "_frame"
    first, second, removal = ZSH_STAGES if framing == "zsh_calls" else HELPER_STAGES

    def line(blocked=False):
        nonlocal serial
        serial += 1
        clock.step("begin", "block" if blocked else "allow")
        row = {"signal": clock.step("signal")}
        row[first], err = captures.take(clock, first)
        row[second], out = captures.take(clock, second)
        row["check"] = clock.step("check")
        stdout, stderr = captures.read(out, len(FRAME)), captures.read(err, 65536)
        stem = inspect_frame(stdout, stderr, blocked, one_start)
        row[frame_stage] = clock.step(frame_stage)
        require(captures.read(out, len(FRAME)) == stdout and captures.read(err, 65536) == stderr,
                "capture changed during framing")
        row[removal] = clock.step(removal)
        captures.removed()
        elapsed = clock.step("ready")
        digest = hashlib.sha256(_command(serial, blocked).encode()).hexdigest()
        if blocked:
            refusals.add(digest)
        else:
            row["accept" if one_start else "consume_ack"] = elapsed
            record = json.loads(private_bytes(directory / (stem + ".json"), 65536))
            state = record["state"]
            require(record["command_sha256"] == digest and record["channel"] == "zsh"
                    and record["session_id"] == session and record["action"] == "allow"
                    and record["interactive"] is True and record["bypass_honored"] is False
                    and state["status"] == "acknowledged" and state["outcome"]["status"] == "committed"
                    and state["outcome"]["observation"] == "zsh_accept_line", "unconfirmed v3 consumption")
        return row

    rows = {"first": [line()], "warm": [line() for _ in range(samples)],
            "refusal_fill": [line(True) for _ in range(retained)]}
    before = _pressure(directory, session, refusals)
    rows["populated"] = [line() for _ in range(samples)]
    require(_pressure(directory, session, refusals) == before, "retained evidence changed")
    rows["helper_only"] = [{key: clock.step("ready", key) for key in (CONTROLS if i % 2 == 0 else reversed(CONTROLS))}
                           for i in range(samples)]
    clock.release("finish")
    return rows, session


def audit(root, session, samples, retained):
    serial = 0
    expected = 1 + 2 * samples + retained
    with (root / "data/tirith/log.jsonl").open("rb") as log:
        for raw in log:
            entry = json.loads(raw)
            if entry.get("entry_type") != "verdict":
                continue
            serial += 1
            require(serial <= expected, "wrong audited check count")
            blocked = 1 + samples < serial <= 1 + samples + retained
            require(entry["session_id"] == session and entry["interactive"] is True
                    and entry["bypass_honored"] is False, "wrong audit context")
            require(entry["command_redacted"] == _command(serial, blocked), "wrong audit command")
            rules = entry["rule_ids"]
            require(entry["action"].lower() == ("block" if blocked else "allow") and isinstance(rules, list)
                    and ("pipe_to_interpreter" in rules if blocked else not rules), "wrong audit decision")
    require(serial == expected, "wrong audited check count")


# Count completed foreground commands in this fixed chain, not forks or all
# descendants. Only the inert env_wc comparison calls env explicitly.
IMAGES = {"signal": (), "mktemp_err": ("mktemp",), "mktemp_out": ("mktemp",),
          "check": ("tirith_check",), "wc_pair_frame": ("wc", "wc"), "wc_single_frame": ("wc",), "rm": ("rm",),
          "create_pair": (), "pair_handoff": (), "zsh_calls_frame": (), "zsh_rm": (), "zsh_calls": (),
          "consume_ack": ("tirith_consume",), "accept": (), "wc_pair": ("wc", "wc"),
          "wc_single": ("wc",), "env_wc": ("env", "wc")}


def summarize(rows):
    images = Counter(image for row in rows for key in row for image in IMAGES[key])
    return {"samples": len(rows), "external_commands": sum(images.values()) - images["env"],
            "executable_invocations": dict(images),
            "stage_ns": {key: LATENCY.ranks([row[key] for row in rows]) for key in rows[0]}}


@contextmanager
def staged_shell(root, env, driver, framing):
    native = CERT.owner_runtime()
    with ExitStack() as resources:
        selector = resources.enter_context(selectors.DefaultSelector())

        def fifo(name):
            os.mkfifo(root / name, 0o600)
            fd = os.open(root / name, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
            resources.callback(os.close, fd)
            return fd

        gate = fifo("gate")
        captures = Captures(fifo("names"))
        resources.callback(captures.close)
        argv = [ZSH, "-dfi", "+m", "-c", driver, ZSH, framing]
        job = native.Job("zsh-stages", argv, root, env, timeout=120)
        try:
            yield Clock(job, gate, selector), captures, job.process.pid
        except BaseException:
            job.kill()
            raise
        finally:
            result, = native.finish([job])
            require(all(result["cleanup"].values()), "incomplete owned process cleanup")
        require(result["exit"] == 0 and not result["failure"] and not result["stdout"], "unexpected shell exit")
        require(not captures.files and captures.receive() is None, "unfinished capture handoff")


def profile(args, report):
    binary, hooks = LATENCY.subject(args.candidate, args.candidate_hooks, "zsh")
    inputs = {"candidate": binary, "hook": hooks / "zsh-hook.zsh", "runner": Path(__file__), "shell": ZSH}
    report["sha256"] = {name: CERT.sha256(path) for name, path in inputs.items()}
    native = CERT.owner_runtime()
    with tempfile.TemporaryDirectory(prefix="tirith-stages-", dir="/tmp") as temp:
        root = Path(temp).resolve()
        env = native.isolated_env(root)
        env.pop("TIRITH_LOG")
        env.pop("TIRITH_AUDIT_DEBUG")
        env.update(TERM="xterm-256color", TIRITH_CERTIFY_BINARY=str(binary), TIRITH_CERTIFY_HOOK_DIR=str(hooks),
                   TIRITH_CERTIFY_SHELLS="zsh", TIRITH_SHELL_DIR=str(hooks.parent))
        (root / ".git").mkdir(mode=0o700)
        (root / "inert.frame").write_bytes(FRAME)
        driver = f"integer one_start={int(args.one_start)}\n" + DRIVER
        with staged_shell(root, env, driver, args.framing) as (clock, captures, pid):
            rows, session = measure(clock, captures, root, pid, args.samples, args.retained, args.framing, args.one_start)
        audit(root, session, args.samples, args.retained)
        require(all(CERT.sha256(path) == report["sha256"][name] for name, path in inputs.items()),
                "measurement input changed")
    report["cohorts"] = {key: summarize(values) for key, values in rows.items()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-hooks", type=Path, required=True)
    parser.add_argument("--framing", choices=LINE_MODES, default="wc_pair",
                        help="scripted protected lines: wc_pair (legacy, default), wc_single, "
                             "or zsh_calls (the hook's own path since the next minor release)")
    parser.add_argument("--one-start", action="store_true",
                        help="let the check consume its own receipt, as the zsh hook asks it to; "
                             "without this flag every allowed line starts a second operation")
    parser.add_argument("--samples", type=int, default=10, help="warm lines per level, 1 to 100")
    parser.add_argument("--retained", type=int, default=8, help="real discarded receipts to retain, 1 to 255")
    args = parser.parse_args(argv)
    report = {"schema_version": 1, "status": "failed", "profile": "zsh_offline_miss", "speed_claim": False,
              "warm_samples_per_level": args.samples, "retained_refusals": args.retained,
              "scripted_line_framing": args.framing, "one_start": args.one_start,
              "host": {"system": platform.system(), "machine": platform.machine()},
              "scope": "Scripted waits including signal overhead, not PTY delivery or kernel tracing. "
                       "Framing counts describe completed scripted calls, not inferred editor behavior. "
                       "Excludes startup, capture observations, shell forks and detached work. env shares its target PID. "
                       "helper_only is an inert diagnostic; populated follows real refusals in the same session."}
    try:
        require(1 <= args.samples <= 100 and 1 <= args.retained <= 255, "sample or pressure bound exceeded")
        profile(args, report)
        report["status"] = "measured"
    except LATENCY.FAILURES + (KeyError, TypeError, AttributeError) as error:
        report["reason"] = LATENCY.reason(error)
    print(json.dumps(report, sort_keys=True))
    return int(report["status"] != "measured")


if __name__ == "__main__":
    sys.exit(main())
