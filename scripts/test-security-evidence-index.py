#!/usr/bin/env python3
"""Offline accounting and disclosure tests; all malformed ledgers stay in memory."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name('security-evidence-index.py').resolve()
spec = importlib.util.spec_from_file_location('security_evidence_index', SCRIPT)
index = importlib.util.module_from_spec(spec)
spec.loader.exec_module(index)


class LedgerIndex(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sha, cls.inputs = index.snapshot()
        cls.report = index.build_index(cls.sha, cls.inputs)

    def test_distinct_inventory_measures_holds_and_review_overrides(self):
        first = self.report['historical']['remediation']
        self.assertEqual(first['measures']['source_records'], 135)
        self.assertEqual(first['measures']['canonical_roots'], 131)
        self.assertEqual(first['measures']['mapping_types'], {'related': 131, 'exact_duplicate': 4})
        sources = first['sources']
        self.assertEqual(sources['ORIGINAL-042']['canonical_root_id'],
                         sources['ADDITIONAL-011']['canonical_root_id'])
        self.assertEqual(sources['ORIGINAL-042']['mapping_type'], 'exact_duplicate')
        self.assertEqual(sources['ORIGINAL-042']['reporting_label'], 'duplicate')
        self.assertEqual(sources['ADDITIONAL-011']['surfaces'], ['ci.action'])
        self.assertEqual(sources['STACK-012']['surfaces'], ['receipt.build'])
        self.assertEqual(sources['ORIGINAL-063']['surfaces'], ['receipt.core'])
        self.assertEqual(sources['ORIGINAL-041']['surfaces'], ['receipt.license'])
        self.assertEqual(sources['ADDITIONAL-013']['surfaces'], ['ci.workflow.release'])

        second = self.report['historical']['deepsec']
        self.assertEqual(second['measures']['statuses'],
                         {'action': 483, 'duplicate': 60, 'hold': 3, 'closed': 3})
        self.assertEqual(second['measures']['canonical_roots'], 489)
        self.assertEqual(second['holds'], ['repo-0037', 'repo-0244', 'repo-0446'])
        self.assertEqual(second['sources']['pr173-0009']['surfaces'], ['ci.repo_ci'])
        self.assertEqual(second['sources']['pr173-0009']['canonical_root_id'], 'repo-0240')
        promoted = second['sources']['repo-0476']
        self.assertEqual(promoted['source_disposition'], 'duplicate')
        self.assertEqual(promoted['reviewed_disposition'], 'fix_reliability')
        self.assertEqual(promoted['canonical_root_id'], 'repo-0476')
        self.assertEqual(second['sources']['repo-0326']['status'], 'closed')
        self.assertEqual(second['sources']['repo-0326']['reporting_label'], 'implemented_but_unverified')
        self.assertEqual(second['sources']['repo-0037']['reporting_label'], 'blocked_on_qualification')
        self.assertEqual(self.report['current']['deepsec_revalidation'], 'missing_evidence')
        self.assertEqual(self.report['current']['release_artifacts'], 'missing_evidence')

    def test_stale_digest_and_duplicate_json_keys_are_not_accepted(self):
        for name in (index.SOURCES, index.DEEPSEC, index.MANIFEST):
            with self.subTest(name=name), self.assertRaises(index.EvidenceError):
                index.build_index(self.sha, {**self.inputs, name: self.inputs[name] + b' '})
        ambiguous = b'{"schema_version": 2, ' + self.inputs[index.FINDINGS].lstrip()[1:]
        with self.assertRaisesRegex(index.EvidenceError, 'duplicate JSON key'):
            index.build_index(self.sha, {**self.inputs, index.FINDINGS: ambiguous})

    def test_unknown_duplicate_missing_and_mismatched_links(self):
        for case in ('unknown', 'duplicate', 'duplicate_claim', 'orphan', 'reverse', 'root', 'seam', 'wrong_owner'):
            ledger = json.loads(self.inputs[index.FINDINGS])
            first, second = ledger['findings'][:2]
            links = first['source_links']
            if case == 'unknown':
                links[0]['source_id'] = 'STACK-999'
            elif case == 'duplicate':
                links.append(dict(links[0], mapped_claims=['other']))
            elif case == 'duplicate_claim':
                links.append(dict(links[0], mapping_type='partial_overlap'))
            elif case == 'orphan':
                links.pop()
            elif case == 'reverse':
                links[0]['canonical_root_id'] = second['finding_id']
            elif case == 'root':
                first['finding_id'] = second['finding_id']
            elif case == 'seam':
                links[0]['affected_seams'] = ['action.yml']
            else:
                dup = links.pop()
                dup['canonical_root_id'] = second['finding_id']
                second['source_links'].append(dup)
            with self.subTest(case=case), self.assertRaises(index.EvidenceError):
                index.build_index(self.sha, {**self.inputs, index.FINDINGS: json.dumps(ledger).encode()})

        sources = json.loads(self.inputs[index.SOURCES])
        ledger = json.loads(self.inputs[index.FINDINGS])
        link = ledger['findings'][0]['source_links'][0]
        for claims in ('main', [], [''], ['main', 'main'], ['second', 'first'],
                       [None], ['Main'], ['not-an-id'], ['a' * 65]):
            link['mapped_claims'] = claims
            with self.subTest(claims=claims), self.assertRaises(index.EvidenceError):
                index.remediation(sources, ledger)

    def test_compound_claims_and_partial_overlap_preserve_the_owner(self):
        sources = json.loads(self.inputs[index.SOURCES])
        ledger = json.loads(self.inputs[index.FINDINGS])
        owner, other = ledger['findings'][:2]
        link = owner['source_links'][0]
        link['mapped_claims'] = ['a', 'main_2', 'z' * 64]
        other['source_links'].append(dict(link, canonical_root_id=other['finding_id'],
                                          mapping_type='partial_overlap', mapped_claims=['main_2']))
        report = index.remediation(sources, ledger)
        source = report['sources'][link['source_id']]
        self.assertEqual(source['canonical_root_id'], owner['finding_id'])
        self.assertEqual(source['partial_overlap'], [other['finding_id']])

    def test_deepsec_rejects_bad_ids_duplicate_chains_and_count_drift(self):
        manifest = json.loads(self.inputs[index.MANIFEST])
        for field, value in (('id', 'repo-9999'), ('id', 'repo-0002'),
                             ('canonicalRoot', 'repo-9999'), ('canonicalRoot', 'pr173-0009'),
                             ('canonicalRoot', 'repo-0037')):
            rows = json.loads(self.inputs[index.DEEPSEC])
            rows[0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(index.EvidenceError):
                index.deepsec(rows, manifest)
        manifest['reviewedAccounting']['holds'] -= 1
        with self.assertRaises(index.EvidenceError):
            index.deepsec(json.loads(self.inputs[index.DEEPSEC]), manifest)

    def test_invalidation_survives_until_the_next_lifecycle_transition(self):
        sources = json.loads(self.inputs[index.SOURCES])
        ledger = json.loads(self.inputs[index.FINDINGS])
        root = ledger['findings'][0]
        root.update(history=[], blockers=[], resolution_route='local')
        source = next(link['source_id'] for link in root['source_links'] if link['mapping_type'] == 'related')
        date = '2026-01-01'

        def record(event, lifecycle, expected, **details):
            root['lifecycle'] = lifecycle
            root['history'].append({'event': event, 'lifecycle': lifecycle, 'date': date,
                                    'reason': 'synthetic', **details})
            with self.subTest(event=event, lifecycle=lifecycle):
                report = index.remediation(sources, ledger)
                self.assertEqual(report['roots'][root['finding_id']]['reporting_label'], expected)
                self.assertEqual(report['sources'][source]['reporting_label'], expected)

        record('imported', 'confirmed_open', 'reported')
        root['reproduction'] = {'state': 'reproduced', 'steps': ['synthetic']}
        record('lifecycle_changed', 'reproduced', 'confirmed')
        record('invalidated', 'confirmed_open', 'invalidated')
        record('evidence_added', 'confirmed_open', 'invalidated')
        blocker = {'blocker_id': 'blocked_fixture', 'reason': 'synthetic', 'opened_date': date, 'closed_date': None}
        root['blockers'].append(blocker)
        record('blocker_added', 'confirmed_open', 'blocked_on_qualification', blocker_id=blocker['blocker_id'])
        blocker['closed_date'] = date
        record('blocker_cleared', 'confirmed_open', 'invalidated', blocker_id=blocker['blocker_id'])
        record('lifecycle_changed', 'reproduced', 'confirmed')
        record('reopened', 'confirmed_open', 'reported')

    def test_candidate_attempts_remain_historical_in_later_ledger_commit(self):
        ledger = json.loads(self.inputs[index.FINDINGS])
        root = ledger['findings'][0]
        root_id = root['finding_id']
        sentinel = '/private/inert-fixture/not-for-disclosure'
        root['title'] = root['source_links'][0]['rationale'] = sentinel
        root['blockers'] = [{'closed_date': None, 'reason': sentinel},
                            {'closed_date': '2026-01-01', 'reason': sentinel}]
        root['resolution_route'] = 'upstream_candidate'
        verification = root['verification']
        verification['regression_test_locators'] = [sentinel]
        old = '1' * 40
        attempt = {'head_sha': old, 'workflow_sha': '2' * 40, 'kind': 'focused',
                   'base_sha': '3' * 40, 'merge_tree_sha': '4' * 40, 'subject_tree_hash': '5' * 64,
                   'result': 'passed', 'command': sentinel, 'log_or_attestation_id': sentinel}
        candidate, ledger_sha = self.sha, '6' * 40
        verification['attempts'] = [attempt] + [
            dict(attempt, head_sha=candidate, result=result)
            for result in ('failed', 'passed', 'blocked_native')
        ]
        report = index.build_index(ledger_sha, {**self.inputs, index.FINDINGS: json.dumps(ledger).encode()})
        self.assertEqual(report['source_sha'], ledger_sha)
        first = report['historical']['remediation']
        self.assertEqual(first['holds'][root_id], {'active_blockers': 1, 'upstream_candidate': True})
        self.assertEqual(first['roots'][root_id]['lifecycle'], root['lifecycle'])
        self.assertEqual(first['roots'][root_id]['reporting_label'], 'blocked_on_qualification')
        attempts = first['roots'][root_id]['attempts']
        self.assertEqual([(item['head_sha'], item['result']) for item in attempts],
                         [(old, 'passed'), (candidate, 'failed'), (candidate, 'passed'),
                          (candidate, 'blocked_native')])
        self.assertEqual(report['current']['exact_head_attempt_results'], {})
        self.assertEqual(report['current']['remediation_revalidation'], 'missing_evidence')
        self.assertEqual(report['current']['merged_main_gate'], 'skipped')
        self.assertNotIn(sentinel, json.dumps(report))


@unittest.skipUnless(os.name == 'posix', 'private file permissions require POSIX')
class PrivateOutput(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.parent = Path(directory.name)
        self.output = self.parent / 'private-path-sentinel.json'

    def invoke(self, *args):
        process = subprocess.run([sys.executable, '-I', str(SCRIPT), *args],
                                 cwd=self.parent, capture_output=True, timeout=10)
        self.assertEqual(process.stdout, b'')
        self.assertNotIn(b'Traceback', process.stderr)
        self.assertNotIn(str(self.parent).encode(), process.stderr)
        self.assertNotIn(self.output.name.encode(), process.stderr)
        return process.returncode

    def test_cli_binds_exact_commit_and_bytes_and_never_replaces_output(self):
        sha, blobs = index.snapshot()
        args = ('--source-sha', sha, '--output', str(self.output))
        self.assertEqual(self.invoke(*args), 0)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        report = json.loads(self.output.read_bytes())
        self.assertEqual(report['source_sha'], sha)
        self.assertEqual(report['input_sha256'],
                         {key: hashlib.sha256(value).hexdigest() for key, value in blobs.items()})
        self.assertNotIn(str(index.ROOT), json.dumps(report))
        self.output.write_bytes(b'retain')
        self.assertNotEqual(self.invoke(*args), 0)
        self.assertEqual(self.output.read_bytes(), b'retain')

    def test_missing_destination_stale_source_and_private_arguments(self):
        self.assertNotEqual(self.invoke(), 0)
        self.assertNotEqual(self.invoke('--source-sha', '0' * 40, '--output', str(self.output)), 0)
        self.assertNotEqual(self.invoke('--output', str(self.output), '--invalid', str(self.output)), 0)
        self.assertFalse(self.output.exists())

    def test_symlink_loop_in_output_parent_does_not_disclose_path(self):
        loop = self.parent / 'loop'
        loop.symlink_to(loop, target_is_directory=True)
        self.assertEqual(self.invoke('--output', str(loop / self.output.name)), 1)

    def test_rejects_checkout_shared_directory_and_symlinks(self):
        with self.assertRaises(index.EvidenceError):
            index.write_private(index.ROOT / 'Cargo.toml', {})
        with self.assertRaises(index.EvidenceError):
            index.write_private(Path(self.output.name), {})
        shared = self.parent / 'shared'
        shared.mkdir()
        shared.chmod(0o755)
        with self.assertRaises(index.EvidenceError):
            index.write_private(shared / 'index.json', {})
        self.assertFalse((shared / 'index.json').exists())
        alias = self.parent / 'alias'
        alias.symlink_to(self.parent, target_is_directory=True)
        with self.assertRaises(index.EvidenceError):
            index.write_private(alias / self.output.name, {})
        target = self.parent / 'must-not-exist'
        self.output.symlink_to(target)
        with self.assertRaises(FileExistsError):
            index.write_private(self.output, {})
        self.assertFalse(target.exists())


if __name__ == '__main__':
    unittest.main()
