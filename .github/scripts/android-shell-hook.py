#!/usr/bin/env python3
"""Type into a real interactive shell that has Tirith's hook, as a person would.

Usage: android-shell-hook.py bash|zsh|fish ATTACK

The shell starts on its own terminal with the start-up files that `tirith setup`
wrote. It must be registered and say that it blocks. A normal command must run
once, ATTACK must be blocked, and the shell must still work afterwards.

Then `exec` replaces the shell in the same process, as people do to reload their
settings, and all of it is checked again. Zsh and fish register again. Bash may
not replace a live registration: it says that receipts are missing, and blocks.
"""
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time
import fcntl

ESCAPES = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Z0-9]|\x1b[=>78]")
# Answers to the questions that fish asks a terminal when it starts.
REPLIES = ((b"\x1b[c", b"\x1b[?62;22c"), (b"\x1b[0c", b"\x1b[?62;22c"), (b"\x1b[6n", b"\x1b[1;1R"))


class Terminal:
    def __init__(self, shell):
        self.output = b""
        environment = dict(os.environ, TERM="xterm-256color")
        environment["PATH"] = os.path.expanduser("~/fake-bin") + os.pathsep + environment["PATH"]
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execvpe(shell, [shell, "-i"], environment)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 200, 0, 0))

    def read(self, seconds):
        """Read for up to `seconds`; False when the shell closed the terminal."""
        if not select.select([self.fd], [], [], seconds)[0]:
            return True
        try:
            data = os.read(self.fd, 65536)
        except OSError:
            return False
        for question, answer in REPLIES:
            for _ in range(data.count(question)):
                os.write(self.fd, answer)
        self.output += data
        return bool(data)

    def text(self):
        return ESCAPES.sub(b"", self.output).decode("utf-8", "replace")

    def wait(self, wanted, seconds, start):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if wanted in self.text()[start:]:
                return True
            if not self.read(0.2):
                break
        return wanted in self.text()[start:]

    def settle(self, quiet, seconds):
        """Wait until the shell wrote nothing for `quiet` seconds."""
        end = time.monotonic() + seconds
        size = -1
        while time.monotonic() < end and size != len(self.output):
            size = len(self.output)
            pause = time.monotonic() + quiet
            while time.monotonic() < pause:
                if not self.read(0.1):
                    return

    def type(self, line):
        for character in line:
            os.write(self.fd, character.encode())
            self.read(0.005)
        os.write(self.fd, b"\r")

    def close(self):
        os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)


ATTACK_RAN = os.path.expanduser("~/attack-ran")
NORMAL_RAN = os.path.expanduser("~/normal-ran")
NO_RECEIPTS = "execution receipts unavailable"


def check(terminal, shell, attack, protocol, since):
    """Use the shell that wrote its first prompt after position `since`."""
    # The shell fills in the answers, so they are not in what was typed.
    add = "echo sum=(math {})" if shell == "fish" else "echo sum=$(({}))"
    problems = []
    if os.path.exists(NORMAL_RAN):
        os.remove(NORMAL_RAN)
    for step, line, answer in (
            ("registration", "echo state=$_TIRITH_RECEIPT_PROTOCOL/$TIRITH_STATUS", f"state={protocol}/blocks"),
            ("a normal command", "echo ran >>$HOME/normal-ran; " + add.format("40 + 2"), "sum=42"),
            ("the attack", attack, "BLOCKED"),
            ("a command after the attack", add.format("50 + 5"), "sum=55")):
        start = len(terminal.text())
        terminal.type(line)
        if not terminal.wait(answer, 30, start):
            problems.append(f"{step}: no '{answer}' on the terminal")
        terminal.settle(1.5, 20)
    if (NO_RECEIPTS in terminal.text()[since:]) != (protocol == 0):
        problems.append(f"protocol {protocol}, but the message about missing receipts says otherwise")
    runs = open(NORMAL_RAN).read().count("ran") if os.path.exists(NORMAL_RAN) else 0
    if runs != 1:
        problems.append(f"the normal command ran {runs} times")
    if os.path.exists(ATTACK_RAN):
        problems.append("the attack ran")
    return problems


def main():
    shell, attack = sys.argv[1:]
    if os.path.exists(ATTACK_RAN):
        os.remove(ATTACK_RAN)
    terminal = Terminal(shell)
    try:
        terminal.settle(3, 40)
        problems = check(terminal, shell, attack, 3, 0)
        since = len(terminal.text())
        terminal.type(f"exec {shell}")
        terminal.settle(3, 40)
        after = check(terminal, shell, attack, 0 if shell == "bash" else 3, since)
        problems += [f"after exec: {problem}" for problem in after]
    finally:
        terminal.close()
    lines = [line.rstrip() for line in terminal.text().replace("\r", "\n").split("\n")]
    print("\n".join(f"        | {line}" for line in lines if line))
    for problem in problems:
        print(f"        {shell}: {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
