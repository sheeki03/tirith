#!/usr/bin/env python3
"""Check the macOS resource collector against programs with known work."""

import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("shell-resource-observer-macos.py")
SPEC = importlib.util.spec_from_file_location("collector", SCRIPT)
COLLECTOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COLLECTOR)

# `case` picks the work. Every case starts a session and a helper, writes once
# and takes one lock: the least a protected session does.
PROGRAM = r'''
#include <copyfile.h>
#include <crt_externs.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static char *self;
static int start(char *const args[], char *const env[]) {
    pid_t child; int status;
    if (posix_spawnp(&child, args[0], NULL, NULL, args, env) || waitpid(child, &status, 0) != child) return 99;
    return WEXITSTATUS(status);
}
static int forked(char *const args[]) {
    pid_t child = fork(); int status;
    if (!child) { execvp(args[0], args); _exit(98); }
    return waitpid(child, &status, 0) == child ? WEXITSTATUS(status) : 99;
}
int main(int argc, char **argv) {
    const char *name = argc > 1 ? argv[1] : ""; self = argv[0];
    if (!strcmp(name, "child")) return getenv("DYLD_INSERT_LIBRARIES") ? 97 : 0;
    if (!strcmp(name, "hold")) {
        int fd = open("lock", O_RDWR); if (flock(fd, LOCK_EX)) return 1;
        printf("held\n"); fflush(stdout); usleep(200000); return 0;
    }
    if (!strcmp(name, "session")) return setsid() < 0;
    if (!strcmp(name, "late")) { setsid(); sleep(20); return 0; }
    if (!strcmp(name, "burn")) { while (clock() < CLOCKS_PER_SEC * 4 / 10); return 0; }
    if (!strcmp(name, "big")) { size_t n = 150 << 20; memset(malloc(n), 1, n); kill(getpid(), SIGKILL); }
    char *child[] = {self, "child", NULL}, *session[] = {self, "session", NULL}, *none[] = {NULL};
    int fd = open("data", O_CREAT | O_RDWR | O_TRUNC, 0600), lock = open("lock", O_CREAT | O_RDWR, 0600);
    if (write(fd, "a", 1) != 1 || flock(lock, LOCK_EX) || flock(lock, LOCK_UN)) return 1;
    if (forked(session) || start(child, none)) return 2;
    if (!strcmp(name, "writes")) {
        struct iovec two[] = {{"b", 1}, {"c", 1}};
        if (writev(fd, two, 2) != 2 || pwrite(fd, "d", 1, 9) != 1) return 3;
        FILE *file = fopen("buffered", "w"); fprintf(file, "one"); fflush(file); fprintf(file, "two"); fclose(file);
        if (dprintf(fd, "%d", 5) != 1 || copyfile("data", "copy", NULL, COPYFILE_DATA)) return 4;
        /* None of these is a write to a regular file. */
        int null = open("/dev/null", O_WRONLY), ends[2]; pipe(ends);
        if (write(null, "x", 1) != 1 || write(ends[1], "x", 1) != 1 || write(fd, "", 0) != 0 || write(99, "x", 1) != -1) return 5;
        printf("ok\n");
    } else if (!strcmp(name, "locks")) {
        struct flock record = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        if (fcntl(fd, F_SETLK, &record)) return 3;
        record.l_type = F_UNLCK; if (fcntl(fd, F_SETLK, &record)) return 4;
        int ends[2]; pipe(ends); pid_t held = fork();
        if (!held) { dup2(ends[1], 1); execl(self, self, "hold", NULL); execv(self, (char *[]){self, "hold", NULL}); _exit(9); }
        char seen; if (read(ends[0], &seen, 1) != 1 || flock(lock, LOCK_EX)) return 5;
        waitpid(held, NULL, 0);
    } else if (!strcmp(name, "refused_lock")) {
        int other = open("lock", O_RDWR); flock(lock, LOCK_EX); flock(other, LOCK_EX | LOCK_NB);
    } else if (!strcmp(name, "starts")) {
        char *leaf[] = {"/usr/bin/true", NULL}, *missing[] = {"/nonexistent/program", NULL};
        char *env[] = {"/usr/bin/env", "-i", "A=b", self, "child", NULL};
        pid_t unused;
        if (start(leaf, *_NSGetEnviron()) || forked(child) || start(env, none)) return 3;
        if (!posix_spawn(&unused, missing[0], NULL, NULL, missing, none) || forked(missing) != 98) return 4;
    } else if (!strcmp(name, "apple_shell")) {
        char *shell[] = {"/bin/sh", "-c", ":", NULL}; start(shell, *_NSGetEnviron());
    } else if (!strcmp(name, "leaf_to_file")) {
        pid_t pid = fork();
        if (!pid) { dup2(fd, 1); execv("/bin/date", (char *[]){"date", NULL}); _exit(9); }
        waitpid(pid, NULL, 0);
    } else if (!strcmp(name, "system")) { system("true");
    } else if (!strcmp(name, "orphan")) {
        pid_t pid = fork();
        if (!pid) { if (!fork()) { while (getppid() != 1) usleep(1000); execv(self, child); } _exit(0); }
        waitpid(pid, NULL, 0); usleep(300000);
    } else if (!strcmp(name, "orphan_child")) {
        /* A detached process that waits for a child of its own. */
        char *burn[] = {self, "burn", NULL}; pid_t pid = fork();
        if (!pid) { if (!fork()) { while (getppid() != 1) usleep(1000); _exit(start(burn, none)); } _exit(0); }
        waitpid(pid, NULL, 0); usleep(900000);
    } else if (!strcmp(name, "killed")) {
        char *big[] = {self, "big", NULL}; start(big, none);
    } else if (!strcmp(name, "fork_running")) {
        if (!fork()) { sleep(20); _exit(0); }
    } else if (!strcmp(name, "still_running")) {
        char *late[] = {self, "late", NULL}; if (!fork()) execv(self, late); usleep(300000);
    } else if (!strcmp(name, "fails")) return 7;
    return 0;
}
'''


@unittest.skipUnless(platform.system() == "Darwin" and platform.machine() == "arm64", "macOS on Apple silicon")
class Collector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.root = Path(cls.folder.name).resolve()
        source = cls.root / "program.c"
        source.write_text(PROGRAM)
        subprocess.run(["/usr/bin/clang", "-arch", "arm64", "-w", "-o", cls.root / "program", source], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def run_case(self, name):
        with tempfile.TemporaryDirectory(dir=self.root) as work:
            before = os.getcwd()
            os.chdir(work)
            try:
                return COLLECTOR.observe([str(self.root / "program"), name], {"TMPDIR": work, "PATH": "/usr/bin:/bin"}, 30)
            finally:
                os.chdir(before)

    def counts(self, name):
        status, counters, problem = self.run_case(name)
        self.assertEqual((status, problem), (0, None), name)
        self.assertGreater(counters["cpu_ns"], 0)
        self.assertGreater(counters["peak_rss_bytes"], 1 << 19)
        return tuple(counters[key] for key in ("process_launches", "filesystem_writes", "lock_acquisitions",
                                               "detached_processes"))

    def test_known_work_is_counted_exactly(self):
        # driver + session + child; one write; one lock; one session
        self.assertEqual(self.counts("plain"), (3, 1, 1, 1))
        # writev, pwrite, two buffered flushes, dprintf, copyfile
        self.assertEqual(self.counts("writes"), (3, 7, 1, 1))
        # true, child, env and its child; two failed starts count nothing
        self.assertEqual(self.counts("starts"), (7, 1, 1, 1))
        self.assertEqual(self.counts("orphan"), (4, 1, 1, 2))

    def test_work_of_a_child_is_counted_whoever_waits_for_it(self):
        _, counters, problem = self.run_case("orphan_child")
        self.assertIsNone(problem)
        self.assertGreater(counters["cpu_ns"], 350_000_000)
        _, counters, problem = self.run_case("killed")
        self.assertIsNone(problem)
        self.assertGreater(counters["peak_rss_bytes"], 140 << 20)

    def test_the_wait_for_a_lock_is_measured(self):
        status, counters, problem = self.run_case("locks")
        self.assertEqual((status, problem), (0, None))
        self.assertEqual(counters["lock_acquisitions"], 4)
        self.assertGreater(counters["lock_wait_ns"], 100_000_000)
        self.assertLess(counters["lock_wait_ns"], 2_000_000_000)

    def test_work_it_cannot_follow_is_never_reported(self):
        for name, reason in (("refused_lock", "between two attempts"), ("apple_shell", "refuses the library"),
                             ("leaf_to_file", "refuses the library"), ("system", "refuses the library"),
                             ("still_running", "still running"), ("fork_running", "still running")):
            status, counters, problem = self.run_case(name)
            self.assertEqual((status, counters), (0, None), name)
            self.assertIn(reason, problem, name)

    def test_damaged_records_are_refused(self):
        row = COLLECTOR.RECORD.pack(b"S", b"\0", 7, 2, 0, 0)
        for data in (b"", row[:-1], row, row + COLLECTOR.RECORD.pack(b"x", b"\0", 7, 0, 0, 0),
                     row + COLLECTOR.RECORD.pack(b"C", b"\0", 7, 8, 0, 0)):
            with self.assertRaises(COLLECTOR.Incomplete):
                COLLECTOR.count(data)

    def test_receipt_matches_the_report_and_the_driver_keeps_its_status(self):
        for name, status, receipt in (("plain", 0, True), ("fails", 7, True), ("system", 0, False)):
            with tempfile.TemporaryDirectory(dir=self.root) as work:
                report = Path(work, "resources.json")
                result = subprocess.run([sys.executable, SCRIPT, self.root / "program", name], cwd=work, capture_output=True,
                                        text=True, env={"PATH": "/usr/bin:/bin", "TMPDIR": work,
                                                        "TIRITH_LATENCY_RESOURCE_REPORT": str(report),
                                                        "TIRITH_LATENCY_RESOURCE_BINDING": "a" * 64})
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                self.assertEqual(report.exists(), receipt)
                if receipt:
                    data = report.read_bytes()
                    self.assertEqual(json.loads(data)["binding_sha256"], "a" * 64)
                    self.assertIn("resource-sha256: " + COLLECTOR.hashlib.sha256(data).hexdigest() + "\n", result.stdout)
                else:
                    self.assertIn("resource-observer: incomplete: ", result.stdout)
                self.assertEqual([path.name for path in Path(work).iterdir() if path.name.startswith("observer-")], [])


if __name__ == "__main__":
    unittest.main()
