# Tirith npm launcher

Install with `npm install -g tirith`. The launcher selects the published package for your operating system and architecture and forwards arguments, output, exit status, and signals to Tirith.

## Next steps

Installing the package does not protect your terminal yet. In zsh, bash or fish, run:

```sh
tirith setup recommended
```

Add `--dry-run` to see the changes first. You can undo them later. Then open a new terminal and run `tirith status`. For PowerShell, follow the [PowerShell setup](https://github.com/sheeki03/tirith/blob/main/docs/user-journeys.md#protect-a-powershell-console) instead.

`tirith onboard` shows how to protect your coding agents.

After an upgrade, open a new terminal and run `tirith doctor`. It names the agent hooks that need a refresh.

## Requirements

Linux npm packages require glibc. The launcher also requires Node 20.13 or later in the 20.x series, or Node 22 or later, with diagnostic reporting enabled. This lets it identify libc without performing network operations. Older Node releases or unavailable reporting fail before selecting or running a native package.

A report that does not identify glibc, as on musl/Alpine, is refused. Updating Node does not make a GNU executable compatible with musl. Use a compatible standalone release where published, an appropriate package channel, or build from source with `cargo install tirith`. A user installation does not require administrator privileges. macOS and Windows do not use this libc check.
