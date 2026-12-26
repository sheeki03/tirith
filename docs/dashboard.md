# Local dashboard

The dashboard is a local web page. It shows what is set up on this computer,
what is missing, and the one command or button for each missing step. It runs on
your computer only, needs no account, and loads no fonts, scripts or other
content from the network.

## Open it

```sh
tirith dashboard
```

`tirith dashboard` (the same as `tirith dashboard open`) starts the local
service, or reuses the one already running, and opens your browser.

- Add `--no-browser` to print the private local URL instead of launching a
  browser.
- Add `--json` to get the launch result as JSON. It includes `single_use_code`
  and `code_expires_in_seconds`.

The URL carries a single-use sign-in code that expires after 2 minutes. The page
exchanges it once for its own browser session and CSRF value. Each launch,
including a reopen of a running service, gets a fresh code and a fresh one-hour
session counted from sign-in. When the session expires, run `tirith dashboard`
again. The service stops on its own after 30 minutes without activity.

## Pages

### Overview

The headline says one of these things:

- **Tirith is not set up in your terminal yet:** no shell starts Tirith.
- **Almost done: open a new terminal:** a shell starts Tirith, but no open
  terminal has loaded it.
- **PowerShell starts Tirith in a new terminal** (on Windows): the start-up file
  is right. The page cannot count open terminals there, and it cannot see whether
  Windows PowerShell runs start-up files at all. If a new Windows PowerShell
  window says that running scripts is disabled, Tirith is not active there. Run
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` and open a new window.
- **Tirith is running in N open terminals:** that many open terminals have
  loaded the current hook. The page also says when terminals still use an older
  hook.
- **Tirith cannot read your policy:** a policy file has a mistake. The headline
  adds **so it refuses every command** when a shell that can block starts Tirith.
  `tirith policy validate` names the field or the line. It checks one file, so
  give it a path when another file has the mistake: `tirith policy validate PATH`.

A loaded hook does not prove that Tirith can block in that terminal. Only
`tirith doctor --verify-shell`, run in the terminal itself, tests that. See
[caller-shell verification](caller-shell-verification.md).

**Get started** has four steps. Each open step has one button or one command, or
says what you have to do by hand:

1. Your terminal: adds Tirith to the start-up file of your shell. This step stays
   open until your usual shell starts Tirith, also when another shell does.
2. How strict: choose a profile. Balanced is recommended.
3. The list of known malicious packages and sites: download or refresh it.
4. Coding agents: how many of the agents on this computer are set up, and which
   of them only get Tirith's tools.

While Tirith cannot read your policy, it refuses changes. Correct the policy file
first; then the steps have their buttons again.

When all four are done, the list becomes one line that you can open. Below it
you can start a [project review](project-review.md) or
[inspect an npm tarball](npm-inspection.md) in the project folder.

### Activity

The commands that Tirith checked, newest first, and what it did: allowed, warned,
asked first or blocked. Each rule has its title, its ID and advice. **Show older
entries** reads further back. You can label a command as expected or unexpected.
A label is only a note and never allows a command.

### Protection

- The Comfortable, Balanced and Strict profiles. The page marks the one in use.
- **Agent skill installs:** a switch, off by default, that blocks every
  [agent skill](troubleshooting.md#agent-skills) install.
- **Package lookups:** what Tirith sends to OSV, deps.dev and ecosyste.ms before
  a package install, and how to turn it off.
- **Label your production accounts:** the command that tells Tirith which cloud
  account or cluster is production.
- **Try a profile on your own commands:** compares the decisions before and after
  a change. It runs none of the commands.
- **Advanced settings:** every personal setting of
  [profiles and settings](profiles-and-settings.md), with its value now and where
  that value comes from.

### Exceptions

List, explain, shorten and revoke [trust grants](trust-grants.md).

### Integrations

- **Your terminals:** each shell on this computer, whether it starts Tirith, and
  the command to set it up or repair it. In Nushell Tirith can only warn. Bash
  blocks only after a self-test, which runs when you set up Bash or run
  `tirith doctor` in it.
- **Coding agents:** each agent that Tirith found, for your account or this
  project: up to date, needs an update, or not set up, with the command to run.
  Some agents, such as Codex, get Tirith's tools but no hook for every command.
  An up-to-date hook does not prove that the agent loads it.
- Reviewed setup, repair and removal for one shell, and the steps of the blocking
  test.

### Settings

- **Version and updates:** the running version and the command that upgrades it.
  The page does not look for a newer version and never replaces the program. It
  says when this computer has more than one Tirith program.
- **After an upgrade:** open a new terminal, update the hooks of your coding
  agents, and restart the daemon if you use it.
- **Threat database:** how many entries it has, the last check, and how often it
  is refreshed. When the automatic refresh is off, the page calls a list **Old**
  after two days. **Refresh threat DB now** runs the same signed update as
  `tirith threat-db update`. See [freshness](threatdb-freshness.md).
- **Saved changes and recovery:** open, retry, cancel or undo a saved change.
- Move, export or delete old log entries.
- A support report with only the entries and changes that you select. You see it
  before you download it.
- [Team policy](team-policy.md) and administrator approval, both closed until you
  open them. Team policy is open when this computer uses a policy server.

## Changes

You see every change before it is applied, and it is saved with an operation ID.
Closing the tab does not cancel a change that is running. Look at the saved
change before you try again: open it in Settings, or run
`tirith policy operation OPERATION_ID`.

## The older HTML report

`tirith dashboard export` writes a static HTML security report to a file; it
is unchanged. `tirith dashboard serve` serves that report on loopback with an
ephemeral token, as before, but now uses the dashboard's loopback transport and
handles HTTP more strictly: a request head must arrive within 1 second, an
absolute-form target with a non-loopback authority gets 403, user info in the
target gets 400, a request that may carry a body closes the connection, and at
most 8 connections (8 requests each) are served at once. It also refuses some
requests 0.4.2 answered: a tab anywhere in the request head, a header name with
a character other than a letter, digit or `-` (for example `X_Foo`), trailing
whitespace or extra words on the request line, a target longer than 2048 bytes
or a path starting with `//` or containing `\` all get 400; a method token
longer than 16 bytes gets 405; and a request head larger than 64 KiB gets 431.
It differs from 0.4.2 in a few more cases: a target containing `#`, any other
ASCII control byte in the request head (or a bare LF inside the request line or
a header value), and an HTTP version other than `HTTP/1.0` or `HTTP/1.1` get 400
and close the connection, where 0.4.2 served `HTTP/0.9` and answered
`HTTP/2.0` and `HTTP/3.0` with 505 on a kept-open connection; leading
whitespace before the method gets 405, where 0.4.2 trimmed the request line;
an `Expect` value other than `100-continue` is ignored, where 0.4.2 answered
417; and responses still carry a `Date` header but no longer the `Server`
header tiny_http added. Every 405 carries `Allow: GET, HEAD` and says the
method must be a token of 1 to 16 bytes. Ordinary browser and `curl` requests
are not affected. See `tirith dashboard --help`.

## Limits

- The dashboard cannot see whether Tirith blocks commands in a terminal. Run
  `tirith doctor --verify-shell` in that terminal for that.
- The list of coding agents covers your account and the folder in which the
  dashboard was started.
- It never replaces the Tirith binary, asks for credentials or elevates. Binary
  updates stay in the terminal.
- "Refresh threat DB now" refuses a redirected database path, an
  administrator-owned data directory, the root account, a remote policy that
  forbids local changes, and a refusal by the task gate (`self_update`
  boundary; under `task_gate.mode: enforce` with
  `action_incomplete_analysis: block` it is always refused). Only one refresh
  runs at a time.
- Read-only views (state, integrations, activity, history, freshness,
  operation status and the job list) never contact a policy server
  themselves. Starting the service resolves the full policy once in the
  background, which can contact a configured remote policy server, and the
  first read waits up to 16 seconds for that result. The effective-policy
  view and applying or undoing a change also resolve the full policy, which
  can. With a legacy remote policy server configured, the
  exceptions list and explain also resolve the full policy when a local policy
  input has changed since the cached snapshot or no full resolution has
  finished yet, so they can contact it too.
- Keep the URL private. On Linux, connections from another ordinary account
  are dropped before they are served. Other platforms have no API for the owner
  of a loopback connection. Root-owned clients and clients missing from the
  kernel's socket tables are still served (a Windows browser reaching a WSL2
  dashboard through the localhost relay, and WSL1), and still need the sign-in
  code.
- The browser cannot choose file paths or send arbitrary file contents.
  Project review and artifact inspection use the service's own project
  directory; a replaced directory requires reopening the dashboard.
- Saved project-review reports live in the service process: at most four, each
  recheckable for ten minutes. Restarting the service requires a fresh review.
- A request whose headers take longer than 1 second is cut off. At most 8
  connections are served at once.
