"""Linux diagnostic replay, never a latency source.

Trace just the driver and its descendants. The trace goes to an anonymous
pipe, not stderr, a public artifact or a temporary log. Never request argv,
the environment or buffer contents. Only counters leave this module.
"""

from concurrent.futures import ThreadPoolExecutor
import os
import re
import select
import time

MAX_BYTES = 16 * 1024 * 1024
MAX_LINE = 16 * 1024
STRACE_REQUIRED = ("Linux replay requires /usr/bin/strace (upstream 6.6+) with --kill-on-exit, "
                   "nanosecond syscall times, descriptor decoding and ptrace access")
# -e raw prints machine words, never paths or argv. The protected driver
# supplies three pointers; execveat also has a dirfd and flags (possibly 0).
_RAW_WORD = rb"(?:0|0x[\da-f]{1,16})"
_POINTER = rb"0x(?=0*[1-9a-f])[\da-f]{1,16}"
_VECTORS = _POINTER + rb"(?:, " + _POINTER + rb"){2}"
EXEC = {
    "execve": re.compile(_VECTORS),
    "execveat": re.compile(_RAW_WORD + rb", " + _VECTORS + rb", " + _RAW_WORD),
}
WRITES = ("write", "writev", "pwrite64", "pwritev", "pwritev2", "sendfile", "splice", "copy_file_range")
CALLS = (*EXEC, *WRITES, "setsid", "flock", "fcntl")
# --status buffers a syscall until completion (no interleaved unfinished
# records). Reject unknown/truncated records instead of dropping observations.
# -yy decorates both arguments and returned descriptors. A '>' can be the
# end of a nested device tag or part of a socket arrow, not the end of the fd.
ENDPOINT = rb"(?:[^<>\[\]\r\n]|\[[^<>\[\]\r\n]+\])+"
# The ptmx peer belongs inside the device tag. The separate (deleted)
# marker belongs only to path descriptors and doesn't change their type.
PATH_INFO = (
    rb"<(?P<path>/[^<>\r\n]*)"
    rb"(?P<device><(?:(?:char|block) \d+:\d+|char 5:2 @/dev/pts/(?:0|[1-9]\d{0,9}))>)?"
    rb">(?:\(deleted\))?"
)
NON_PATH_INFO = (
    rb"<(?:(?:pipe|socket|eventfd|pidfd):\[\d+\]"
    # Newer strace -yy expands eventfd metadata on both fcntl descriptors.
    rb"|\{eventfd-count=(?:0|0x[1-9a-f][0-9a-f]{0,15}), eventfd-id=(?:0|[1-9]\d{0,9}), eventfd-semaphore=[01]\}"
    rb"|anon_inode:(?:\[[\w:-]+\]|[\w:-]+)"
    rb"|(?:UNIX(?:-[A-Z]+)?|(?:TCP|UDP|UDPLITE|RAW|SCTP)(?:v6)?|NETLINK|PACKET):"
    rb"\[" + ENDPOINT + rb"(?:->" + ENDPOINT + rb")?\])>"
)
FD_INFO = rb"(?:" + PATH_INFO + rb"|" + NON_PATH_INFO + rb")"
FD_ARGUMENT = re.compile(rb"(?:\d+(?P<info>" + FD_INFO + rb")?|-\d+), ")
EVENT = re.compile(
    rb"\s*\d+\s+(?P<call>\w+)\((?P<args>.*)\)\s+=\s+"
    rb"(?P<result>0x[\da-f]{1,16}|-?(?:0|[1-9]\d{0,19}))"
    rb"(?:(?P<fd>" + FD_INFO + rb")"
    rb"| (?P<error>E\w+ \([^<>\r\n]+\)|\(errno \d+\))"
    rb"| (?P<note>\([^<>()\r\n]+\)))?"
    rb"\s+<(?P<seconds>\d{1,10})\.(?P<nanos>\d{9})>"
)


class Incomplete(ValueError):
    """A local observer cannot establish complete coverage on this host."""


class UnmeasuredLockWait(Incomplete):
    """Syscall durations cannot account for time between acquisition attempts."""


def descriptor(arguments):
    match = FD_ARGUMENT.match(arguments)
    if not match or match.end() == len(arguments):
        raise Incomplete
    return match


def file_destination(call, arguments):
    fd = descriptor(arguments)
    if call in ("splice", "copy_file_range"):
        # fd_out is third. A comma in fd_in's path is not an argument separator.
        offset, _, rest = arguments[fd.end():].partition(b", ")
        if not offset:
            raise Incomplete
        fd = descriptor(rest)
    if not fd["info"]:
        raise Incomplete
    return fd["path"] is not None and fd["device"] is None


def lock_acquisition(call, arguments, returned_fd):
    # Never interpret names or flags embedded in a descriptor as a lock.
    operation = arguments[descriptor(arguments).end():]
    if call == "flock":
        lock = re.fullmatch(rb"LOCK_(SH|EX|UN)(?:\|LOCK_NB)?", operation)
        if not lock:
            raise Incomplete
        return lock[1] != b"UN"

    command, _, payload = operation.partition(b", ")
    if not re.fullmatch(rb"F_[A-Z0-9_]+", command):
        raise Incomplete
    if returned_fd and command not in (b"F_DUPFD", b"F_DUPFD_CLOEXEC"):
        raise Incomplete
    if not re.fullmatch(rb"F_(?:OFD_)?SETLKW?(?:64)?", command):
        return False
    lock = re.fullmatch(rb"\{l_type=F_(RD|WR|UN)LCK(?:, [^{}]+)?\}", payload)
    if not lock:
        raise Incomplete
    return lock[1] != b"UN"


class Trace:
    def __init__(self):
        self.launches = self.writes = self.locks = self.wait_ns = 0
        self.session_leaders = set()

    def event(self, line):
        match = EVENT.fullmatch(line)
        if not match:
            raise Incomplete
        call = match["call"].decode("ascii")
        args, result = match["args"], int(match["result"], 0)
        if (call not in CALLS or (match["error"] and result != -1)
                or (match["fd"] and (call != "fcntl" or result < 0))
                or (match["note"] and call != "fcntl")):
            raise Incomplete
        if call in EXEC:
            if not EXEC[call].fullmatch(args) or (result != 0 and not match["error"]):
                raise Incomplete
            # Count successful image launches, including re-exec in the same
            # process. A fork, an exec failure and a distinct PID are not execs.
            self.launches += result == 0
        elif call == "setsid":
            if args or (result <= 0 and not match["error"]):
                raise Incomplete
            if result > 0:
                self.session_leaders.add(result)
        elif call in WRITES:
            if result > 0 and file_destination(call, args):
                self.writes += 1
        elif lock_acquisition(call, args, match["fd"]):
            # A failed acquisition may be retried after a userspace sleep.
            # Preserve that gap as unknown even if a later attempt succeeds.
            if result != 0:
                self.wait_ns = None
                return
            self.locks += 1
            if self.wait_ns is not None:
                self.wait_ns += int(match["seconds"]) * 1_000_000_000 + int(match["nanos"])

    def counters(self, adopted):
        # Report this only after draining the trace and checking the driver.
        if self.wait_ns is None:
            raise UnmeasuredLockWait
        # A protected PTY must launch the driver, shell and subject, create a
        # session and acquire locks. A partial/empty trace is not zero work.
        if (adopted is None or not self.session_leaders or self.launches < 3
                or not self.writes or not self.locks):
            raise Incomplete
        return {"process_launches": self.launches, "filesystem_writes": self.writes,
                "lock_acquisitions": self.locks, "lock_wait_ns": self.wait_ns,
                # Include the PTY's own new session and every orphan actually
                # reaped by the dedicated subreaper, without counting it twice.
                "detached_processes": len(self.session_leaders.union(adopted))}


def read_trace(reader, deadline):
    trace = Trace()
    total, tail = 0, b""
    with reader:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([reader], [], [], remaining)[0]:
                raise Incomplete
            block = os.read(reader.fileno(), MAX_LINE)
            if not block:
                if trace is None or tail:
                    raise Incomplete
                return trace
            # Once invalid, discard the entire observation but keep draining
            # until EOF or the original deadline. Closing early makes strace
            # inject broken-pipe diagnostics into the driver's test output.
            if trace is None:
                continue
            total += len(block)
            if total > MAX_BYTES:
                trace = None
                continue
            lines = (tail + block).split(b"\n")
            tail = lines.pop()
            try:
                if len(tail) > MAX_LINE:
                    raise Incomplete
                for line in lines:
                    if len(line) > MAX_LINE:
                        raise Incomplete
                    trace.event(line)
            except Incomplete:
                trace = None


def observe(run, tracer, command, env, timeout):
    # The reviewed owner retains the tracer's leader through group cleanup.
    # --kill-on-exit also covers tracees that moved into their own sessions.
    # The driver never inherits the worker's pipe descriptors. Keep a reader
    # active throughout so a full trace pipe cannot stall the benchmark.
    with ThreadPoolExecutor(1) as pool:
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb") as reader:
            with os.fdopen(write_fd, "wb"):
                future = pool.submit(read_trace, reader, time.monotonic() + timeout + 5)
                argv = [tracer, "-f", "--kill-on-exit", "-qq", "-yy", "-s", "0",
                        "--syscall-times=ns", "-e", "status=successful,failed", "-e", "signal=none",
                        "-e", "trace=" + ",".join(CALLS), "-e", "raw=" + ",".join(EXEC),
                        "-o", f"/proc/{os.getpid()}/fd/{write_fd}", "--", *command]
                result = run(argv, env, timeout)
            # Drop our writer before awaiting EOF, even on driver failure.
            try:
                return result, future.result()
            except Incomplete:
                # Return the owned command result even for malformed traces:
                # the caller must reap adoptees and preserve driver failures.
                return result, None


def supported(run, tracer):
    # Check the real flags, ptrace permission and trace pipe before a long
    # cohort. A version banner or an untraced exit zero proves none of them.
    result, trace = observe(run, tracer, ["/usr/bin/true"], {"LC_ALL": "C"}, 15)
    return (result.returncode == 0 and "strace:" not in result.stdout
            and trace is not None and trace.launches > 0)
