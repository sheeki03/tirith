#!/usr/bin/env python3
"""macOS resource collector for measure-shell-latency.py --resource-observer.

macOS has no system-call tracer that works without administrator rights. This
collector counts inside each process instead: a small library, compiled from
the source below, is loaded into the driver, the shell and Tirith. It records
program starts, writes to regular files, lock acquisitions with their waiting
time, and new sessions. Nothing it sees is a timing sample.

Apple's own programs refuse such a library while System Integrity Protection is
on, and are never given it here. So each observed start must report back. A
program that does not must be one of LEAVES, which start nothing and whose
output does not go to a file here. Anything else ends as "incomplete": in
particular /bin/zsh, /bin/bash and /bin/sh. Use a shell from elsewhere, for
example the one Homebrew builds. Never read an incomplete run as zero.

The report holds counters only: no arguments, paths, environment or contents.
"""

import collections
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import struct
import subprocess
import sys
import tempfile
import time

LIBRARY = r'''
#include <crt_externs.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/clonefile.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* Replacements also apply to calls between the system's own libraries, so the
   lowest call is enough: execvp ends in execve, fwrite in write$NOCANCEL. */
#define REPLACE(mine, theirs) \
    __attribute__((used, section("__DATA,__interpose"))) \
    static const struct { const void *new, *old; } swap_##mine = {(const void *)mine, (const void *)theirs}

/* One fixed-size record per event, appended in one write. */
struct record { char kind, leaf, pad[6]; int32_t pid, other; int64_t value, extra; };
static char library[PATH_MAX], events[PATH_MAX], shim[PATH_MAX];

static void note(char kind, char leaf, pid_t other, int64_t value, int64_t extra) {
    int saved = errno;
    struct record row = {kind, leaf, {0}, getpid(), other, value, extra};
    int fd = open(events, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 || write(fd, &row, sizeof row) != sizeof row) abort();
    close(fd);
    errno = saved;
}

static int64_t now(void) { return (int64_t)clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW); }
static int regular(int fd) {
    struct stat info; int saved = errno;
    int answer = fstat(fd, &info) == 0 && S_ISREG(info.st_mode);
    errno = saved; return answer;
}
static void wrote(int fd, int64_t result) { if (result > 0 && regular(fd)) note('W', 0, 0, 0, 0); }

#define UNCANCELLED(name) __asm("_" #name "$NOCANCEL")
extern ssize_t n_write(int, const void *, size_t) UNCANCELLED(write);
extern ssize_t n_writev(int, const struct iovec *, int) UNCANCELLED(writev);
extern ssize_t n_pwrite(int, const void *, size_t, off_t) UNCANCELLED(pwrite);
extern int n_fcntl(int, int, ...) UNCANCELLED(fcntl);

static ssize_t o_write(int fd, const void *data, size_t size) { ssize_t n = write(fd, data, size); wrote(fd, n); return n; }
static ssize_t o_writev(int fd, const struct iovec *v, int c) { ssize_t n = writev(fd, v, c); wrote(fd, n); return n; }
static ssize_t o_pwrite(int fd, const void *data, size_t size, off_t at) { ssize_t n = pwrite(fd, data, size, at); wrote(fd, n); return n; }
static ssize_t o_pwritev(int fd, const struct iovec *v, int c, off_t at) { ssize_t n = pwritev(fd, v, c, at); wrote(fd, n); return n; }
static ssize_t u_write(int fd, const void *data, size_t size) { ssize_t n = n_write(fd, data, size); wrote(fd, n); return n; }
static ssize_t u_writev(int fd, const struct iovec *v, int c) { ssize_t n = n_writev(fd, v, c); wrote(fd, n); return n; }
static ssize_t u_pwrite(int fd, const void *data, size_t size, off_t at) { ssize_t n = n_pwrite(fd, data, size, at); wrote(fd, n); return n; }
REPLACE(o_write, write); REPLACE(o_writev, writev); REPLACE(o_pwrite, pwrite); REPLACE(o_pwritev, pwritev);
REPLACE(u_write, n_write); REPLACE(u_writev, n_writev); REPLACE(u_pwrite, n_pwrite);

/* A clone is one write, like copy_file_range in the Linux trace. */
static int cloned(int result) { if (result == 0) note('W', 0, 0, 0, 0); return result; }
static int o_clonefileat(int d, const char *a, int e, const char *b, uint32_t f) { return cloned(clonefileat(d, a, e, b, f)); }
static int o_fclonefileat(int a, int e, const char *b, uint32_t f) { return cloned(fclonefileat(a, e, b, f)); }
REPLACE(o_clonefileat, clonefileat); REPLACE(o_fclonefileat, fclonefileat);

/* A failed attempt may be repeated after a pause nobody measures: 'U'. */
static int locked(int64_t began, int result) {
    int64_t waited = now() - began;
    note(result == 0 ? 'K' : 'U', 0, 0, waited, 0); return result;
}
static int o_flock(int fd, int operation) {
    if (operation & LOCK_UN) return flock(fd, operation);
    int64_t began = now(); return locked(began, flock(fd, operation));
}
static int record_lock(int (*call)(int, int, ...), int fd, int command, void *argument) {
    int takes = command == F_SETLK || command == F_SETLKW || command == F_SETLKWTIMEOUT
        || command == F_OFD_SETLK || command == F_OFD_SETLKW || command == F_OFD_SETLKWTIMEOUT;
    if (!takes || ((struct flock *)argument)->l_type == F_UNLCK) return call(fd, command, argument);
    int64_t began = now(); return locked(began, call(fd, command, argument));
}
static int o_fcntl(int fd, int command, ...) {
    va_list list; va_start(list, command); void *argument = va_arg(list, void *); va_end(list);
    return record_lock(fcntl, fd, command, argument);
}
static int u_fcntl(int fd, int command, ...) {
    va_list list; va_start(list, command); void *argument = va_arg(list, void *); va_end(list);
    return record_lock(n_fcntl, fd, command, argument);
}
REPLACE(o_flock, flock); REPLACE(o_fcntl, fcntl); REPLACE(u_fcntl, n_fcntl);

static pid_t o_setsid(void) { pid_t id = setsid(); if (id > 0) note('D', 0, id, 0, 0); return id; }
REPLACE(o_setsid, setsid);

/* A child that starts no program announces itself in no other way. */
static pid_t o_fork(void) { pid_t id = fork(); if (id > 0) note('F', 0, id, 0, 0); return id; }
REPLACE(o_fork, fork);

/* Apple's own programs drop the library. With System Integrity Protection off,
   as on hosted runners, some take it and others then fail to start. Never offer
   it to them, so that a run means the same on every Mac. */
static int apples(const char *file) {
    static const char *folders[] = {"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/System/", NULL};
    for (int i = 0; folders[i]; i++) if (!strncmp(file, folders[i], strlen(folders[i]))) return 1;
    return 0;
}
/* The child gets the library again even when its environment was cleared. */
static char **environment(const char *file, char *const given[]) {
    size_t count = 0; while (given && given[count]) count++;
    char **copy = calloc(count + 2, sizeof *copy), *entry = NULL;
    if (!copy || asprintf(&entry, "DYLD_INSERT_LIBRARIES=%s", library) < 0) abort();
    size_t used = 0;
    for (size_t i = 0; i < count; i++)
        if (strncmp(given[i], "DYLD_INSERT_LIBRARIES=", 22)) copy[used++] = given[i];
    if (!apples(file)) copy[used] = entry;
    return copy;
}

/* Apple programs that start nothing. The last flag says whether their output
   goes to a file: then their own writes would be missing. */
static char leaf(const char *file) {
    static const char *names[] = {"/bin/cat", "/bin/date", "/bin/ls", "/bin/mkdir", "/bin/rm", "/bin/rmdir",
        "/bin/sleep", "/bin/stty", "/usr/bin/id", "/usr/bin/mktemp", "/usr/bin/stat", "/usr/bin/true",
        "/usr/bin/tty", "/usr/bin/uname", "/usr/bin/wc", "/usr/bin/env", NULL};
    for (int i = 0; names[i]; i++) if (!strcmp(file, names[i])) return !strcmp(file, "/usr/bin/env") ? 'e' : 'l';
    return 0;
}
/* env is Apple's too, and drops the library before it starts its command. Let
   it start a helper of ours that puts the library back. NULL: not understood. */
static char **through_env(char *const argv[]) {
    size_t count = 0, at = 1; while (argv[count]) count++;
    if (at < count && !strcmp(argv[at], "-i")) at++;
    if (at < count && argv[at][0] == '-') return NULL;
    while (at < count && strchr(argv[at], '=')) at++;
    if (at >= count) return NULL;
    char **copy = calloc(count + 2, sizeof *copy); if (!copy) abort();
    memcpy(copy, argv, at * sizeof *copy); copy[at] = shim;
    memcpy(copy + at + 1, argv + at, (count - at) * sizeof *copy); return copy;
}
static char *const *prepared(const char *file, char *const argv[], char *kind) {
    *kind = leaf(file);
    if (*kind != 'e') return argv;
    char **changed = through_env(argv);
    if (!changed) { *kind = 0; return argv; }
    return changed;
}

static int o_posix_spawn(pid_t *pid, const char *file, const posix_spawn_file_actions_t *actions,
                         const posix_spawnattr_t *attributes, char *const argv[], char *const envp[]) {
    pid_t child = 0; char kind; short flags = 0; char *const *args = prepared(file, argv, &kind);
    if (attributes) posix_spawnattr_getflags(attributes, &flags);
    if (flags & POSIX_SPAWN_SETEXEC) { note('?', 0, 0, 0, 0); return posix_spawn(pid, file, actions, attributes, argv, envp); }
    /* Where its output goes is hidden in the file actions, unless there are none. */
    if (kind && (actions || regular(1) || regular(2))) kind = 0;
    int result = posix_spawn(&child, file, actions, attributes, args, environment(file, envp ? envp : *_NSGetEnviron()));
    if (result == 0) {
        note('L', kind, child, 0, 0);
        if (flags & POSIX_SPAWN_SETSID) note('D', 0, child, 0, 0);
        if (pid) *pid = child;
    }
    return result;
}
REPLACE(o_posix_spawn, posix_spawn);

/* A successful exec does not return, so announce it and take it back. */
static int o_execve(const char *file, char *const argv[], char *const envp[]) {
    char kind; char *const *args = prepared(file, argv, &kind);
    if (kind && (regular(1) || regular(2))) kind = 0;
    char **with = environment(file, envp);
    note('L', kind, getpid(), 0, 0);
    int result = execve(file, args, with);
    note('C', 0, getpid(), 0, 0); return result;
}
REPLACE(o_execve, execve);

static int64_t spent(const struct rusage *use) {
    return ((int64_t)use->ru_utime.tv_sec + use->ru_stime.tv_sec) * 1000000000
         + ((int64_t)use->ru_utime.tv_usec + use->ru_stime.tv_usec) * 1000;
}
/* The totals include the children this process has waited for. */
static void ended(void) {
    struct rusage own, waited; getrusage(RUSAGE_SELF, &own); getrusage(RUSAGE_CHILDREN, &waited);
    note('E', 0, getppid(), spent(&own) + spent(&waited),
         own.ru_maxrss > waited.ru_maxrss ? own.ru_maxrss : waited.ru_maxrss);
}
static void o__exit(int status) { ended(); _exit(status); }
REPLACE(o__exit, _exit);

__attribute__((constructor)) static void began(void) {
    const char *value = getenv("DYLD_INSERT_LIBRARIES");
    if (!value || strlen(value) >= sizeof library - 16) abort();
    strcpy(library, value);
    char *slash = strrchr(library, '/'); if (!slash) abort();
    snprintf(events, sizeof events, "%.*s/events", (int)(slash - library), library);
    snprintf(shim, sizeof shim, "%.*s/again", (int)(slash - library), library);
    /* The observed programs must not see how they are observed. */
    unsetenv("DYLD_INSERT_LIBRARIES");
    note('S', 0, getppid(), 0, 0);
}
'''

# Started by env, which has dropped the library: puts it back.
AGAIN = r'''
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
struct record { char kind, leaf, pad[6]; int32_t pid, other; int64_t value, extra; };
int main(int argc, char **argv) {
    char self[PATH_MAX], path[PATH_MAX]; uint32_t size = sizeof self;
    if (argc < 2 || _NSGetExecutablePath(self, &size)) return 126;
    char *slash = strrchr(self, '/'); if (!slash) return 126;
    *slash = 0; snprintf(path, sizeof path, "%s/events", self);
    struct record row = {'L', 0, {0}, getpid(), getpid(), 0, 0};
    int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 || write(fd, &row, sizeof row) != sizeof row) return 126;
    snprintf(path, sizeof path, "%s/observe.dylib", self);
    if (setenv("DYLD_INSERT_LIBRARIES", path, 1)) return 126;
    execvp(argv[1], argv + 1);
    row.kind = 'C'; if (write(fd, &row, sizeof row) != sizeof row) return 126;
    return 127;
}
'''

RECORD = struct.Struct("=cc6xiiqq")
MAX_EVENTS = 64 * 1024 * 1024
TIMEOUT = 115  # The caller allows 120 seconds for one session.


class Incomplete(ValueError):
    """The run cannot account for all of its work."""


def count(data):
    """Reduce the records of one run to counters, or refuse."""
    if not data or len(data) % RECORD.size or len(data) > MAX_EVENTS:
        raise Incomplete("no usable records")
    launches, leaders, started = 0, set(), collections.Counter()
    expected = collections.defaultdict(list)
    writes = locks = waited = detached_cpu = detached_rss = 0
    orphans, ends, parents = set(), {}, {}
    for kind, leaf, pid, other, value, extra in RECORD.iter_unpack(data):
        if kind == b"S":
            started[pid] += 1
            parents[pid] = other
            if other == 1:
                orphans.add(pid)
        elif kind == b"L":
            expected[other].append(leaf)
        elif kind == b"C":
            if not expected[other]:
                raise Incomplete("a failed start without its attempt")
            expected[other].pop()
        elif kind == b"W":
            writes += 1
        elif kind == b"K":
            locks += 1
            waited += value
        elif kind == b"U":
            raise Incomplete("time between two attempts to take a lock is unknown")
        elif kind == b"D":
            leaders.add(other)
        elif kind == b"F":
            parents.setdefault(other, pid)
        elif kind == b"E":
            ends[pid] = (value, extra)
            if other == 1:
                orphans.add(pid)
        else:
            raise Incomplete("a program was started in a way that cannot be followed")
    for pid, attempts in expected.items():
        launches += len(attempts)
        # The driver itself reports without an attempt: the runner started it.
        reported = started.get(pid, 0)
        silent = [leaf for leaf in attempts if leaf == b"\0"]
        if reported != len(silent):
            raise Incomplete("a program did not report back: it refuses the library")
    unannounced = [pid for pid in started if pid not in expected]
    if len(unannounced) != 1 or started[unannounced[0]] != 1:
        raise Incomplete("a program reported back that nobody was seen to start")
    for pid, parent in parents.items():
        # Killed, or now a program that cannot report. Its parent waited for it
        # and reports in its place.
        if pid not in ends and parent not in ends:
            raise Incomplete("a program ended without its totals, and so did its parent")
    for pid in orphans:
        if pid not in ends:
            raise Incomplete("a detached program ended without its totals")
        detached_cpu += ends[pid][0]
        detached_rss = max(detached_rss, ends[pid][1])
    launches += 1
    if not leaders or launches < 3 or not writes or not locks:
        raise Incomplete("the driver, a shell, a session and a lock are expected")
    return {"process_launches": launches, "filesystem_writes": writes, "lock_acquisitions": locks,
            "lock_wait_ns": waited, "detached_processes": len(leaders | orphans)}, \
        detached_cpu, detached_rss, set(started) | set(parents)


def build(folder):
    """Compile the two sources above. Return the library's path."""
    outputs = {"observe.dylib": (LIBRARY, ["-dynamiclib"]), "again": (AGAIN, [])}
    for name, (source, extra) in outputs.items():
        path = folder / (name + ".c")
        path.write_text(source)
        subprocess.run(["/usr/bin/clang", "-arch", "arm64", "-O1", "-Wall", "-Werror", "-Wno-deprecated-declarations",
                        *extra, "-o", folder / name, path], check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60,
                       env={"PATH": "/usr/bin:/bin", "TMPDIR": str(folder), "HOME": str(folder)})
    (folder / "events").touch(0o600)
    return folder / "observe.dylib"


def alive(pids):
    for pid in pids:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        except PermissionError:
            continue  # The number belongs to somebody else by now.
        return True
    return False


def observe(command, environment, timeout=TIMEOUT):
    """Run the command. Return its exit status and its counters or the reason why not."""
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise Incomplete("macOS on Apple silicon only")
    folder = Path(tempfile.mkdtemp(prefix="observer-", dir=environment.get("TMPDIR"))).resolve()
    try:
        library = build(folder)
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        status = subprocess.run(command, env={**environment, "DYLD_INSERT_LIBRARIES": str(library)},
                                timeout=timeout).returncode
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        try:
            deadline = time.monotonic() + 2
            while True:
                counters, cpu, peak, pids = count((folder / "events").read_bytes())
                if not alive(pids):
                    break
                if time.monotonic() > deadline:
                    raise Incomplete("a program is still running after the driver")
                time.sleep(0.02)
            counters, cpu, peak, _ = count((folder / "events").read_bytes())
        except Incomplete as error:
            return status, None, str(error)
        spent = sum(getattr(after, key) - getattr(before, key) for key in ("ru_utime", "ru_stime"))
        # ru_maxrss also covers the compiler, which ran first. Each process
        # reports its own peak instead.
        counters.update(cpu_ns=round(spent * 1e9) + cpu, peak_rss_bytes=max(peak, tree_peak(folder)))
        return status, counters, None
    finally:
        shutil.rmtree(folder)


def tree_peak(folder):
    return max((extra for kind, _, _, _, _, extra in RECORD.iter_unpack((folder / "events").read_bytes())
                if kind == b"E"), default=0)


def main():
    environment = dict(os.environ)
    report = environment.pop("TIRITH_LATENCY_RESOURCE_REPORT", "")
    binding = environment.pop("TIRITH_LATENCY_RESOURCE_BINDING", "")
    if len(sys.argv) < 2 or not Path(report).is_absolute() or not re.fullmatch(r"[0-9a-f]{64}", binding):
        print("resource-observer: started without its report and binding", file=sys.stderr)
        return 2
    try:
        status, counters, problem = observe(sys.argv[1:], environment)
    except (Incomplete, subprocess.SubprocessError, OSError) as error:
        print("resource-observer: incomplete:", error if isinstance(error, Incomplete) else type(error).__name__)
        return 1
    if problem:
        # No receipt line: the caller refuses the observation.
        print("resource-observer: incomplete:", problem)
        return status
    data = json.dumps({"schema_version": 1, "status": "complete", "scope": "driver_tree",
                       "binding_sha256": binding, "resources": counters}, sort_keys=True).encode()
    with open(report, "xb") as output:
        output.write(data)
    sys.stdout.flush()
    print("resource-sha256:", hashlib.sha256(data).hexdigest())
    return status


if __name__ == "__main__":
    sys.exit(main())
