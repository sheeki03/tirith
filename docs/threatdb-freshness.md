# ThreatDB freshness

The threat database is a signed file that Tirith downloads and verifies. Its
freshness report tells you how old the database and its source data really
are, without contacting the network.

In 0.5.0 the source ages are not available yet. The feed publishes the signed
source-integrity sidecar only when the v2 threat feed is enabled (see the
[v2 rollout](threatdb-v2-rollout.md)), and it is not enabled in 0.5.0. Until
then `freshness.source_evidence` is `unavailable`, `freshness.sources` is
empty, and `tirith threat-db update` prints a "source evidence HTTP 404"
notice. `publication_age_seconds` is still reported, and the signed database
still updates and protects normally.

## Check freshness

```sh
tirith threat-db status --json
tirith threat-db health --json
```

Both include a `freshness` object:

| Field | Meaning |
|---|---|
| `publication_age_seconds` | Time since the signed database build timestamp. `publication_time_basis` says that the actual upload time is unknown. |
| `revision_age_seconds` | Age of the exact source commit used in this database. A months-old unchanged upstream is not automatically lagging. |
| `observation_age_seconds` | Age of the last upstream comparison included in this generation. It does not claim that upstream is still unchanged today. |
| `known_upstream_lag_seconds` | Difference between the observed upstream commit time and the published source commit time. Unknown when no matching observation exists. |
| `upstream_commits_ahead` | How many commits the verified upstream comparison is ahead. Unknown when GitHub could not compare the published pin with the observed upstream commit; `known_upstream_lag_seconds` still comes from the commit times. |
| `reviewed_pin_adoption_required` | The observed upstream differs from the published pin and needs review before adoption. It does not say that a review was opened or approved. |
| `lag_exceeds_reviewed_budget` | The observed lag exceeds the per-source budget in the reviewed pin manifest. |
| `accepted`, `rejected`, `accepted_fraction` | Parser outcomes when the database was compiled. They measure coverage, not completeness or effectiveness. |

`health --json` also has `last_update`: the last attempt, the failing phase and
category, the verified sequence still in use, a stable incident key, the count
of consecutive failures and the recovery time. `partial` means the primary
database updated but supplemental feeds did not. It contains no request URLs or
credentials.

## Update now

```sh
tirith threat-db update
```

Or use **Refresh threat DB now** on the [dashboard](dashboard.md)'s Settings
page; it runs the same signed update. Unless `auto_update_hours` is 0, Tirith
also refreshes the database in the background about every
`auto_update_hours` hours, 24 by default. To change this for yourself:

```sh
tirith policy setting auto_update_hours 72   # every 3 days
tirith policy setting auto_update_hours 0    # off
```

The value is a whole number of hours from 0 to 720, and counts from the next
refresh on. Off means that Tirith learns about new malicious packages and sites
only when you run `tirith threat-db update`.

An update downloads the database, its signed source-integrity sidecar and its
merged provenance. The pinned Ed25519 key must verify the sidecar, and its
sequence, format and database SHA-256 must match the installed database. Reads
check these bindings again, so a stale or edited local evidence file cannot make
another database look current.

Downloads make at most three attempts (two retries) on transient failures (HTTP
408, 429, 500, 502, 503 and 504, and a stalled server) within the original time
budget. Each
attempt waits for response headers for an equal share of the remaining budget;
the last attempt gets all of it. A valid `Retry-After` is honored when it fits
the budget.

## How new source data gets in

Three sources are fixed to exact revisions: OpenSSF, Datadog and the ecosyste.ms
typosquat list. Every night at 01:37 UTC the
[source watcher](../.github/workflows/threatdb-source-pins.yml) looks for newer
revisions. It builds a test database from each one alone and from all of them
together, with a test key. If every check passes and nothing unusual would be
blocked, a separate job commits the new revisions and their attribution to
`main`. The build at 04:15 UTC then signs and publishes the database. Neither
watcher job has the signing key. Nothing is adopted between 03:45 and 05:00 UTC,
so that the build never finds a `main` that has moved.

In every other case the last good revisions stay in use and the watcher run
fails. The daily health report shows the first failed night and raises an alert
after the second one in a row. The run's summary names the reason:

| Reason | What was found | What to do |
|---|---|---|
| `popular_site`, `part_of_a_known_site`, `whole_hosting_service` | A new host that many people use, or whose subdomains they use | If the report only names a service that malware used, add it to [`shared_services.txt`](../crates/tirith/assets/data/shared_services.txt). |
| `used_package_blocked_in_every_version` | A package with real use would be blocked completely | Check the registry and the advisories. If only some releases are bad, add it to [`withheld_package_claims.txt`](../crates/tirith/assets/data/withheld_package_claims.txt). |
| `used_package_blocked_in_many_versions` | A package with real use got ten or more blocked releases at once | The same. An upstream record with an open range can cover every release. |
| `used_package_called_a_typosquat` | A package with real use is on the typosquat list | Check the registry and report a wrong entry upstream. |
| `shared_or_special_address` | An address that many sites share, or that is not public | Add it to `shared_services.txt`. |
| `many_new_…`, `many_lost_…` | A larger change than one day normally brings | Read the upstream change before adopting it. |
| `unusual_host_name` | A name that is not a normal host name | Fix the reader or report it upstream. |
| `no_comparison`, `not_compared` | The comparison lists could not be downloaded or read | Run the watcher again. |

If a held host, address or package is right as it is, add it with the evidence to
[`threatdb-confirmed-blocks.txt`](../.github/threatdb-confirmed-blocks.txt), and
the next run adopts it. A maintainer can also adopt the revisions by hand: the
run's `threatdb-pin-validation` artifact has the matching pin file and `NOTICE`.

"Real use" means 50,000 npm downloads a month, a place among the 15,000 most
downloaded PyPI packages, or a name in Tirith's own package lists. The other
comparison lists are the Tranco site ranking and the Public Suffix List. They
never enter a database. A wrong entry for a less used package can still get in.

The trials cover the v1 database. While the v2 threat feed is enabled, revisions
are only adopted by hand.

### Lists kept in this repository

Some sources are read into a small text file here instead of being fixed to a
revision. A comment at the top of each file names its sources and licences.

| File | Contents | How it changes |
|---|---|---|
| [`malware_domains.txt`](../crates/tirith/assets/data/malware_domains.txt) | Host names from Emerging Threats rules of the last 365 days. Tirith only **warns** about them. | [Every night](../.github/workflows/threatdb-watch-list.yml) at 02:52 UTC. A list that changes by more than a quarter, or has fewer than 700 names, is refused and the run fails. The daily health report raises an alert after the second night without a refresh. |
| [`advisory_packages.txt`](../crates/tirith/assets/data/advisory_packages.txt) | Malicious packages from reviewed GitHub advisories and RustSec | By a pull request with the output of `update-threat-indicators.py packages`. It leaves out and prints every record that would block a release people can still install. |
| [`reported_hosts.txt`](../crates/tirith/assets/data/reported_hosts.txt) | Hosts from Talos, Huntress and Datadog reports. Tirith **blocks** them. | By a pull request, one host at a time. No shared services, hacked businesses or addresses. |

To accept a large change of the first list, read the difference and run:

```sh
python3 .github/scripts/threatdb_adoption.py references --output /tmp/lists
python3 .github/scripts/update-threat-indicators.py domains --references /tmp/lists --large-change
```

Tirith 0.5.3 and older ignore records whose source they do not know, so the
Emerging Threats, GitHub and RustSec entries work from the next release on. When
an older source reports the same package, its label stays and nobody loses the
block. The hosts from incident reports work with every installed version.

## Limits

- Freshness reads work offline and never infer fresh source content from a
  recent rebuild. A future timestamp gives an unknown age and
  `clock_skew: true`, never a zero age. Missing evidence stays unknown.
- A database published without a signed source-integrity sidecar cannot report
  authenticated source ages. Every database is published that way until the v2
  threat feed is enabled, so in 0.5.0 `tirith threat-db update` cannot fetch
  the evidence and prints the "source evidence HTTP 404" notice instead. Once
  the sidecar is published, the same command fetches it for the installed
  generation.
- A source-evidence outage never replaces or invalidates a verified database;
  freshness is then reported unavailable.
- TLS or connection-identity failures, permanent HTTP statuses, invalid
  responses, and schema, identity, completeness or integrity failures are not
  retried.
- The dashboard refresh refuses a redirected database path, an
  administrator-owned data directory, the root account, and a remote policy that
  forbids local changes.
- `age_hours` in `status` stays for compatibility; prefer the `freshness`
  fields.
