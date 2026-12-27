# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in tirith, please report it responsibly.

**Preferred:** [GitHub Security Advisory](../../security/advisories/new) — creates a private channel between you and the maintainers.

**Alternative:** Email security@tirith.sh

### What to include

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

## Response expectations

| Stage | Timeline |
|-------|----------|
| Acknowledgment | Within 48 hours |
| Initial assessment | Within 1 week |
| Fix or mitigation | Within 2 weeks for critical issues |

We will coordinate disclosure timing with you. We won't publish details until a fix is available.

## Scope

**In scope** — these are security vulnerabilities:

- **Missing check**: A shell, coding agent or tool that Tirith says it covers, but whose commands it never sees
- **Shell injection via hooks**: Tirith's shell hooks introducing command injection vectors
- **Audit log tampering**: Ability to suppress or forge audit log entries
- **Policy bypass**: Circumventing blocklist/allowlist enforcement
- **Information disclosure**: Tirith leaking sensitive data beyond the local audit log

**Missed patterns** — bugs, but please report them privately too:

- A command, URL or file that an existing rule should catch, but does not in one
  particular spelling. Tirith looks for known patterns, so it cannot recognize
  every form. We fix these in a normal release and credit you in the changelog.
  They get no advisory and no CVE of their own.

**Not in scope**:

- False positives (non-malicious commands flagged) — file a regular bug report
- Detection of novel attack techniques not covered by existing rules — file a feature request
- Issues requiring local root/admin access — tirith does not defend against privileged local attackers

## Data handling

Tirith's command parser, local rules, and `paste` analysis run locally. A
normal `check` may enrich package-install candidates through the enabled OSV,
deps.dev, ecosyste.ms, Safe Browsing, or KEV providers; those requests can
disclose the parsed package name and version or constraint to the provider.
Use `tirith check --offline` (or disable the corresponding policy providers) to
guarantee that runtime enrichment makes no network request. Offline mode is
enforced in both the direct and daemon-backed check paths; an unavailable local
answer is reported as incomplete rather than silently going online.

A `check` of a command that installs an agent skill, such as
`npx skills add owner/repo`, downloads that skill to read it first. The requests
go to the site named in the command, to the addresses in that site's skill
catalog and to where these redirect, or to GitHub's hosts for a GitHub
repository. A host on the list of malicious sources is not contacted. They carry no policy, project or
credential data and use the installer's user agent, `node`, so the site cannot
single out the check. Private addresses are refused, nothing that arrives is run
or unpacked to disk, and the result is kept in the local cache for ten minutes.
Offline mode and `block_skill_installs: true` make none of these requests.

A `check` also starts a detached, rate-limited refresh of the signed threat
database when one is due (every 24 hours by default) and, on a device enrolled
in a team policy, a refresh of that policy cache. Neither delays the command.
Set `threat_intel.auto_update_hours: 0` to turn the database refresh off;
offline mode skips both.

- `paste` makes no network calls.
- Tirith sends no telemetry, analytics, or crash reports.
- By default, analysis results are written to a local JSONL audit log and go
  nowhere else. Two operator-configured settings send them off the machine:
  when both `TIRITH_SERVER_URL` and `TIRITH_API_KEY` are set, each audit entry
  is also queued and uploaded to that server, and a policy `webhooks` entry
  posts a notification for findings at or above its severity. In offline
  mode neither request is made: the audit entry stays queued and a later
  online run uploads it, and no webhook is posted for that check. (0.5.0
  made both requests in offline mode as well.)
- The log does not keep full command text. It stores a secret-redacted
  preview: the whole command when that is 80 bytes or shorter, otherwise its
  first 80 bytes. An upload carries the same preview. A webhook carries a
  redacted preview of up to 200 characters.

The audit log lives at `$XDG_DATA_HOME/tirith/log.jsonl` (normally
`~/.local/share/tirith/log.jsonl`, or the platform equivalent). Disable it with
`TIRITH_LOG=0`.

Every checked command is in the log before it may run. On macOS, Tirith hands
the entry to the operating system in a fixed order and does not wait until the
drive has stored it. A crash of Tirith or of the terminal loses nothing. A power
cut or a system crash can lose the last entries, but it cannot damage the log or
make it look truncated. If you need every entry on the drive before the command
runs, use `audit_flush_to_disk: true`, which costs about 12 ms per command on a
fast internal drive. Trust changes, `tirith run` approvals and capsule receipts
always wait for the drive, and so does every entry on Linux and Windows.

There is no unrelated phone-home behavior.

## Release verification

Release artifacts are built via GitHub Actions with:
- [Sigstore cosign](https://github.com/sigstore/cosign) signatures using GitHub OIDC
- [SLSA provenance](https://slsa.dev) generation
- SHA-256 checksums for all archives

Verify a release:
```bash
TAG=vX.Y.Z  # replace with the exact immutable release tag you downloaded
cosign verify-blob \
  --signature checksums.txt.sig \
  --certificate checksums.txt.pem \
  --certificate-identity "https://github.com/sheeki03/tirith/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt
sha256sum --check --strict checksums.txt
```

## Supported versions

The latest published minor release line receives security fixes. Older minor
lines receive best-effort support only; upgrade before reporting a result as a
current-version vulnerability. Code on an unreleased branch or integration
stack is not a supported release until its protected tag and artifacts exist.

Beginning with v0.5.0, 0.5.x is the supported release line, and v0.5.4 is the
current published release. The 0.4.x line now receives best-effort support only.
