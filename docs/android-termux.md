# Android and Termux

Tirith runs in [Termux](https://termux.dev) and checks the commands that you
type in Bash, Zsh or Fish. It needs no root and no `sudo`.

## Install

There is a download for 64-bit ARM devices with Android 7 or later. It starts
with the first release after 0.5.4. In Termux:

```sh
curl -fsSLO https://raw.githubusercontent.com/sheeki03/tirith/main/scripts/install.sh
TIRITH_ALLOW_UNSIGNED=1 sh install.sh
tirith setup recommended
```

Then open a new terminal session.

The installer puts `tirith` into Termux's own `bin` folder. It refuses to run as
root, in a 32-bit Termux, on another processor, and on Android outside Termux.

**About `TIRITH_ALLOW_UNSIGNED=1`:** every release has a checksum and a signature.
Checking the signature needs `cosign`, and Termux has no package for it. With this
setting the installer checks the checksum only. That finds a damaged download, but
not a forged release. Leave it out if you have built `cosign` yourself and placed
it in Termux's `bin` folder.

There is no npm package for Android. Do not use a Linux download: Android has
another C library.

## Update

```sh
tirith update --allow-unsigned
```

`--allow-unsigned` has the same reason and the same limit as above.
`tirith update --rollback` goes back to the version before. Open a new session
afterwards.

## What works

| Feature | On Android |
| --- | --- |
| Checking commands and pasted text | Works |
| Shell hooks | Bash, Zsh and Fish. Bash blocks after its self-test, which the setup runs; `tirith doctor` shows the result. After `exec zsh` or `exec fish` nothing changes. After `exec bash` Tirith still blocks, but says that receipts are unavailable |
| Threat database, audit log, `tirith doctor`, checkpoints | Work |
| Hooks in Git repositories | Works with Termux's `git` |
| Hooks for coding agents | Work with Termux's `python`. Tested for Claude Code, with the event that it sends but without Claude Code itself |
| Trust for one project (`--scope project`) | Android 11 or later. Older versions end an app that asks when a folder was created |
| `tirith install` | Checks only (`--no-exec`). It does not start the package manager; run that yourself |
| `tirith run` | Checks only (`--no-exec`), as on every system but Linux |
| Clipboard | Not available. `tirith clipboard scan` answers `no_backend` and checks nothing |
| Containment (`tirith capsule`) | Not available. A command that needs it is refused |
| `tirith daemon` | Works while Termux runs |
| `tirith dashboard` | Works while Termux runs. If no browser opens, open the address that it prints |
| The separate program that approves package installations | Not available. It exists only for 64-bit Intel and AMD Linux |

Another app on the device cannot change Tirith's files or settings. A program
that you run in Termux can: it has the same rights as you.

## How it is tested

[A workflow](../.github/workflows/android.yml) builds Tirith for Android and runs
it for each change of the code:

- in the Termux app on an Android 10 and an Android 16 emulator (x86_64), under
  Android's own app sandbox. It installs Tirith, sets up the three shells, types a
  normal and a dangerous command in a real terminal and checks that only the
  normal one ran, also after `exec`. Tirith's unit tests run there too.
- in Termux's container on an ARM machine. This is the program that you download,
  with Android's C library, but not on Android's kernel.

Each release runs the ARM program in that container before it is published.

We have not tested it on a phone ourselves yet. If something does not work on
yours, please open an issue with the output of `tirith doctor`.

## Build it yourself

For another processor, or to use the current source, build it in Termux:

```sh
pkg install rust clang make git
git clone https://github.com/sheeki03/tirith
cd tirith
cargo build --locked --release --bin tirith
install -m 755 target/release/tirith "$PREFIX/bin/tirith"
tirith setup recommended
```

`tirith update` has no download for other processors. Build again instead.
