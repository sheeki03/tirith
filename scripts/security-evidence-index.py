#!/usr/bin/env python3
"""Index historical ledger metadata at committed HEAD, not working-tree edits.

Python 3.11+. Use --output /absolute/private-directory/index.json (new file,
owner-only directory outside the checkout). No archived reports, private
reproductions or external attestations are opened. This is not a closure gate.
"""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = 'Cargo.toml'
SOURCES = 'docs/security/remediation/source-index.json'
FINDINGS = 'docs/security/remediation/findings.json'
MANIFEST = 'docs/security/deepsec-remediation/ledger-manifest.json'
DEEPSEC = 'docs/security/deepsec-remediation/remediation-map.json'
INPUTS = (WORKSPACE, SOURCES, FINDINGS, MANIFEST, DEEPSEC)
# The public DeepSec validator locks the manifest, which in turn locks the map.
MANIFEST_SHA256 = '3af16f8a67b21b889a5050f6e5c907fbbd2d1fb5dc19368a761d9e38a94b9af5'
REPORTS = {'stack': 26, 'addendum': 1, 'additional': 41, 'original': 67}
DUPLICATES = {'ORIGINAL-001': 'STACK-001', 'ORIGINAL-014': 'STACK-002',
              'ORIGINAL-042': 'ADDITIONAL-011', 'ORIGINAL-048': 'ADDITIONAL-035'}
LIFECYCLES = ('confirmed_open', 'reproduced', 'implemented', 'layer_verified',
              'stack_verified', 'ready_to_merge', 'merged_verified')
ATTEMPT_KINDS = ('baseline', 'focused', 'benign', 'adversarial', 'platform',
                 'performance', 'ux', 'packaging', 'review', 'release')
CLAIM_RE = re.compile(r'[a-z][a-z0-9_]{0,63}')
DEEPSEC_LABELS = {
    'fix_security': 'reported', 'fix_reliability': 'reported', 'duplicate': 'duplicate',
    'needs_more_evidence': 'blocked_on_qualification',
    'do_not_fix_design_decision': 'accepted_limitation',
    'do_not_fix_false_positive': 'invalidated', 'already_fixed': 'implemented_but_unverified',
}
# Only explicit ledger seams. In particular a build or license receipt is not
# evidence about shell receipts, and a coarse module is not a workflow name.
SURFACES = {
    'crates/tirith-core/src/receipt.rs': 'receipt.core',
    'crates/tirith-core/src/build_receipt.rs': 'receipt.build',
    'tools/license-server/src/routes/receipt.rs': 'receipt.license',
    'action.yml': 'ci.action',
    'crates/tirith-core/src/workflow_artifacts.rs': 'ci.workflow_artifacts',
    'fuzz/fuzz_targets/workflow_artifact.rs': 'ci.workflow_artifact_fuzz',
    **{f'.github/workflows/{name}.yml': f'ci.workflow.{name}'
       for name in ('bench', 'fuzz', 'release', 'threatdb')},
}


class EvidenceError(ValueError):
    """Only constant, disclosure-safe messages may reach the CLI."""


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def git(*args):
    # No replacement objects, lazy fetches, inherited repository overrides or
    # filters. Read exactly the named committed blobs, never ledger-supplied paths.
    env = {'PATH': os.environ['PATH'], 'GIT_CONFIG_GLOBAL': os.devnull,
           'GIT_CONFIG_NOSYSTEM': '1', 'GIT_NO_REPLACE_OBJECTS': '1',
           'GIT_NO_LAZY_FETCH': '1', 'GIT_ALLOW_PROTOCOL': '', 'GIT_OPTIONAL_LOCKS': '0'}
    return subprocess.check_output(['git', *args], cwd=ROOT, env=env, stderr=subprocess.DEVNULL)


def snapshot(expected_sha=None):
    sha = git('rev-parse', '--verify', 'HEAD^{commit}').decode('ascii').strip()
    require(re.fullmatch('[0-9a-f]{40}', sha) and expected_sha in (None, sha),
            'expected source revision does not match committed HEAD')
    return sha, {name: git('cat-file', 'blob', f'{sha}:{name}') for name in INPUTS}


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate JSON key')
    return result


def by_id(rows, field, expected):
    indexed = {row[field]: row for row in rows}
    require(len(indexed) == len(rows) and indexed.keys() == expected,
            'duplicate, missing or unknown ledger ID')
    return indexed


def revision(value):
    require(re.fullmatch('[0-9a-f]{40}', value), 'invalid ledger revision')
    return value


def digest(value):
    require(re.fullmatch('[0-9a-f]{64}', value), 'invalid evidence digest')
    return value


def claim_ids(values):
    require(isinstance(values, list) and values, 'nonempty source claim list required')
    previous = ''
    for value in values:
        require(isinstance(value, str) and CLAIM_RE.fullmatch(value) and previous < value,
                'source claims must be sorted, unique IDs')
        previous = value
    return tuple(values)


def historical_label(finding, held):
    # An initial import is a report, not a successful reproduction. Even
    # merged_verified is not qualification of this checkout or a release.
    if held:
        return 'blocked_on_qualification'
    # Advances and resets change lifecycle. Evidence, route and blocker
    # updates at the same stage do not supersede an invalidation.
    for entry in reversed(finding['history']):
        if entry['lifecycle'] != finding['lifecycle']:
            break
        if entry['event'] == 'invalidated':
            return 'invalidated'
    if finding['lifecycle'] == 'confirmed_open':
        return 'reported'
    if finding['lifecycle'] == 'reproduced':
        return 'confirmed'
    return 'implemented_but_unverified'


def attempt_record(attempt):
    require(attempt['kind'] in ATTEMPT_KINDS and
            attempt['result'] in ('passed', 'failed', 'blocked_native'), 'unknown attempt status')
    return {
        'head_sha': revision(attempt['head_sha']), 'base_sha': revision(attempt['base_sha']),
        'workflow_sha': revision(attempt['workflow_sha']), 'merge_tree_sha': revision(attempt['merge_tree_sha']),
        'subject_tree_hash': digest(attempt['subject_tree_hash']),
        'kind': attempt['kind'], 'result': attempt['result'],
    }


def remediation(index, ledger):
    require(index['schema_version'] == 1 and ledger['schema_version'] == 2 and
            index['expected_counts'] == {'by_report': REPORTS, 'total': sum(REPORTS.values())},
            'unexpected remediation inventory')
    reports = by_id(index['reports'], 'report_id', REPORTS.keys())
    expected = {f'{name.upper()}-{n:03d}': name for name, count in REPORTS.items()
                for n in range(1, count + 1)}
    rows = by_id(index['sources'], 'source_id', expected.keys())
    sources = {}
    for source_id, row in rows.items():
        name = expected[source_id]
        report = reports[name]
        require(row['report_id'] == name and report['expected_rows'] == REPORTS[name] and
                row['vulnerable_commit'] == report['vulnerable_commit'], 'source report mismatch')
        sources[source_id] = {'report_id': name}

    findings = by_id(ledger['findings'], 'finding_id',
                     {f'TIRITH-SEC-{n:04d}' for n in range(1, len(rows) - len(DUPLICATES) + 1)})
    roots, holds = {}, {}
    attempts_by_result = Counter()
    for root_id, finding in findings.items():
        lifecycle, route = finding['lifecycle'], finding['resolution_route']
        reproduction = finding['reproduction']['state']
        require(lifecycle in LIFECYCLES and finding['history'][-1]['lifecycle'] == lifecycle and
                reproduction in ('not_recorded', 'reproduced', 'not_applicable') and
                route in ('local', 'upstream_candidate', 'upstream_verified'),
                'unknown or inconsistent remediation status')
        active = sum(item['closed_date'] is None for item in finding['blockers'])
        if active or route == 'upstream_candidate':
            holds[root_id] = {'active_blockers': active, 'upstream_candidate': route == 'upstream_candidate'}
        verification = finding['verification']
        attempts = [attempt_record(attempt) for attempt in verification['attempts']]
        attempts_by_result.update(item['result'] for item in attempts)
        roots[root_id] = {
            'lifecycle': lifecycle, 'resolution_route': route, 'reproduction_state': reproduction,
            'reporting_label': historical_label(finding, root_id in holds),
            'fix_commits': [revision(sha) for sha in finding['remediation']['fix_commits']],
            'verification_commits': {key: revision(verification[key])
                                     for key in ('layer_commit', 'stack_commit', 'merge_commit')
                                     if verification[key] is not None},
            'regression_test_count': len(verification['regression_test_locators']),
            'attempts': attempts,
        }
        claims = set()
        for link in finding['source_links']:
            source_id, kind = link['source_id'], link['mapping_type']
            require(source_id in sources and link['canonical_root_id'] == root_id,
                    'unknown source or mismatched reverse link')
            key = source_id, claim_ids(link['mapped_claims'])
            require(key not in claims, 'duplicate source claim mapping')
            claims.add(key)
            row = rows[source_id]
            seams = {item['path'] for item in row['evidence']} or {'report-only:' + row['section']}
            require(link['affected_seams'] == sorted(seams), 'source seam mismatch')
            source = sources[source_id]
            if kind in ('partial_overlap', 'superseded'):
                links = source.setdefault(kind, [])
                if root_id not in links:
                    links.append(root_id)
                continue
            owner_kind = 'exact_duplicate' if source_id in DUPLICATES else 'related'
            require(kind == owner_kind and 'canonical_root_id' not in source,
                    'invalid or duplicate owning link')
            label = 'duplicate' if kind == 'exact_duplicate' else roots[root_id]['reporting_label']
            source.update(canonical_root_id=root_id, mapping_type=kind, reporting_label=label,
                          surfaces=sorted(SURFACES[path] for path in seams if path in SURFACES))

    require({row.get('canonical_root_id') for row in sources.values()} == roots.keys(),
            'unmapped source or root')
    for duplicate, primary in DUPLICATES.items():
        require(sources[duplicate]['canonical_root_id'] == sources[primary]['canonical_root_id'],
                'duplicate does not inherit its primary root')
    return {
        'declared_reports': {
            key: {'revision': revision(report['vulnerable_commit']), 'rows': report['expected_rows'],
                  'origin_sha256': digest(report['origin_sha256']),
                  'normalized_sha256': digest(report['normalized_sha256'])}
            for key, report in reports.items()
        },
        'sources': sources, 'roots': roots, 'holds': holds,
        'measures': {'source_records': len(sources), 'canonical_roots': len(roots),
                     'mapping_types': Counter(row['mapping_type'] for row in sources.values()),
                     'lifecycles': Counter(row['lifecycle'] for row in roots.values()),
                     'attempt_results': attempts_by_result},
    }


def deepsec(rows, manifest):
    expected = {f'{prefix}-{n:04d}' for prefix, size in (('repo', 502), ('pr173', 29), ('pr172', 18))
                for n in range(1, size + 1)}
    indexed = by_id(rows, 'id', expected)
    records, holds = {}, []
    for source_id, row in indexed.items():
        root_id, status = row['canonicalRoot'], row['status']
        if status == 'duplicate':
            require(root_id in indexed and indexed[root_id]['status'] == 'action',
                    'invalid DeepSec duplicate target')
        else:
            require(root_id == source_id, 'invalid DeepSec canonical root')
        if status == 'hold':
            holds.append(source_id)
        # The locked public map is metadata-only. Project explicit fields even
        # here; do not copy new fields into an evidence report by default.
        records[source_id] = {
            'canonical_root_id': root_id, 'status': status, 'priority': row['priority'],
            'reporting_label': DEEPSEC_LABELS[row['reviewedDisposition']],
            'source_disposition': row['sourceDisposition'], 'reviewed_disposition': row['reviewedDisposition'],
            'owner_track': row['ownerTrack'], 'owner_package': row['ownerPackage'],
            'surfaces': ['ci.repo_ci'] if row['module'] == 'repo_ci' else [],
        }
    statuses = Counter(row['status'] for row in rows)
    counts = manifest['reviewedAccounting']
    require(len(rows) == manifest['artifacts']['remediation-map.json']['rowCount'] and
            statuses == {'action': counts['actionRoots'], 'duplicate': counts['duplicates'],
                         'closed': counts['closedNoFixOrAlreadyFixed'], 'hold': counts['holds']},
            'DeepSec accounting mismatch')
    evidence = manifest['sourceEvidence']
    return {
        'declared_evidence': {
            'revision': revision(evidence['targetRevision']),
            'collection_sha256': digest(evidence['collectionSha256']),
            'report_json_sha256': digest(evidence['reportJsonSha256']),
            'report_markdown_sha256': digest(evidence['reportMarkdownSha256']),
        },
        'sources': records, 'holds': holds,
        'measures': {'source_records': len(rows), 'canonical_roots': len(rows) - statuses['duplicate'],
                     'reviewed_obligations': statuses['action'], 'statuses': statuses,
                     'source_dispositions': Counter(row['sourceDisposition'] for row in rows),
                     'reviewed_dispositions': Counter(row['reviewedDisposition'] for row in rows)},
    }


def build_index(sha, blobs):
    revision(sha)
    hashes = {name: hashlib.sha256(blobs[name]).hexdigest() for name in INPUTS}
    version = tomllib.loads(blobs[WORKSPACE].decode('utf-8'))['workspace']['package']['version']
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version), 'invalid workspace version')
    require(hashes[MANIFEST] == MANIFEST_SHA256, 'DeepSec manifest changed')
    manifest = json.loads(blobs[MANIFEST], object_pairs_hook=unique_object)
    ledger = json.loads(blobs[FINDINGS], object_pairs_hook=unique_object)
    require(hashes[DEEPSEC] == manifest['artifacts']['remediation-map.json']['sha256'] and
            hashes[SOURCES] == ledger['source_index_sha256'], 'ledger input digest mismatch')
    first = remediation(json.loads(blobs[SOURCES], object_pairs_hook=unique_object), ledger)
    second = deepsec(json.loads(blobs[DEEPSEC], object_pairs_hook=unique_object), manifest)
    return {
        'schema_version': 1, 'scope': 'historical_ledgers_only', 'source_sha': sha,
        'input_sha256': hashes,
        # These inventories overlap. Never add their counts or translate a
        # historical disposition, tag or single attempt into candidate closure.
        'historical': {'remediation': first, 'deepsec': second},
        'current': {
            # The ledger commit records earlier candidates, not attempts on itself.
            'workspace_version': version, 'exact_head_attempt_results': {},
            'remediation_revalidation': 'missing_evidence',
            'deepsec_revalidation': 'missing_evidence', 'release_artifacts': 'missing_evidence',
            'release_candidate_gate': 'skipped', 'merged_main_gate': 'skipped',
        },
    }


def write_private(output, report):
    require(os.name == 'posix', 'private output requires POSIX ownership and modes')
    require(output.is_absolute() and output.name and '..' not in output.parts,
            'output must be an absolute file path')
    try:
        parent = output.parent.resolve(strict=True)
    except RuntimeError:  # Python 3.11–3.12 report symlink loops outside OSError.
        raise EvidenceError('cannot resolve output directory') from None
    require(ROOT not in output.parents and ROOT not in (parent, *parent.parents) and
            not output.parent.is_symlink(), 'output must be outside the checkout')
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        require(info.st_uid == os.geteuid() and not stat.S_IMODE(info.st_mode) & 0o077,
                'output directory must be owned by the caller and private')
        fd = os.open(output.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(report, stream, sort_keys=True, indent=2)
            stream.write('\n')
    finally:
        os.close(directory)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'invalid arguments; see --help\n')


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--source-sha', help='require this full Git commit at HEAD')
    parser.add_argument('--output', type=Path, required=True, help='new private JSON file')
    args = parser.parse_args()
    try:
        write_private(args.output, build_index(*snapshot(args.source_sha)))
    except EvidenceError as exc:
        print(exc, file=sys.stderr)
        return 1
    except (OSError, subprocess.CalledProcessError, KeyError, IndexError, TypeError,
            ValueError, RecursionError):
        # Neither parser diagnostics, git errors nor file names are disclosure-safe.
        print('cannot read committed inputs, parse ledger data or create private output', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
