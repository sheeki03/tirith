#!/usr/bin/env python3
"""Admit retained checks for one reviewed scope, not a release. Python 3.11+.

Run this reviewed copy offline against a fresh, immutable download tree. Supply
both hashes independently of the downloads. --inventory freezes the required
checks and exact build/run inputs; --index is the trusted collector's receipt
index AFTER the producer-specific verification, upload and retrieval checks.
Never construct the inventory from observed rows, nor receipts from the download.

Both JSON objects: schema_version=1, scope, source_sha, version, lock_sha256,
artifacts=[{index, caller, platform, target, toolchain, workflow_sha, run_id,
run_attempt, harness_sha256, inputs, ...}]. IDs are canonical decimal strings;
index is a relative path in a separate directory per upload, ending in index.json.
Every run must use a single attempt. Security checks in the same run must
agree on workflow, inventory, reviewed base and checker across selected hosts.
Only the Linux security upload may share a receipt: <root>/decisions/index.json
and <root>/callers/index.json each retain their own index_sha256 and reviewed
checks under that same extraction root.
Inventory entries add records=[{item_id, case_id, mode, evidence_location}].
Collector entries instead add job, verification (both GitHub outcomes), the
verified index_sha256 and upload (the upload-artifact step's outcome and outputs).
The collector also binds the inventory_sha256 at top level. An archive digest is
NOT the digest of its index. Authenticate uploads and verify archive bytes before
extraction; this checker reads only the retained indexes and named evidence.

Callers: native/{shell,unix,windows,targets,hook}, decisions, callers, dependency/<lane>.
For callers, inputs.targets maps each selected Cargo target to independent
binary_sha256 and harness_sha256 pins. The entry harness hash covers the
canonical target-to-harness map. Pin the runtime too for CLI consumers and
the canonical pending list; passing a selection never qualifies the register.
Historical inputs pin historical_source_sha, historical_lock_sha256 and
historical_fuzz_lock_sha256 in addition to the dispatch revision's graphs.
The historical 1.83.0 workspace is not a candidate consumer lane.
Each 1.89.0 MSRV entry independently pins package_toolchain, the staged
tirith-core package_sha256 and cli_package_sha256, even without a release
entry. Set api_graph to proposed and pin both {published,packaged}_api_source_sha256
and {published,packaged}_api_lock_sha256 from the reviewed consumers and their
expected resolved locks. Only the published probe uses consumer_supported.rs
with the published feature; the staged probe uses consumer_proposed.rs.
Release inputs pin binaries (the exact bin-name to SHA-256 map) and package_sha256.
Archive and source pins must agree across all selected lanes and runs.
The workflow's observe-msrv subcommand checks local pre-upload observations
only; it does not issue an offline admission result or replace the receipt index.
See test-qualification-index.py for concrete inputs. A caller means that specific
producer only; preflight, interactive delivery, execution and unrelated report
formats are not interchangeable. This does not confer package or signing authority.
"""

import argparse
from datetime import date
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tomllib


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NATIVE = sibling('qualification-evidence')
CONTRACTS = sibling('check-security-contracts')
HEALTH = sibling('dependency-health')
HEADER = {'schema_version', 'scope', 'source_sha', 'version', 'lock_sha256'}
BINDINGS = {'index', 'caller', 'platform', 'target', 'toolchain', 'workflow_sha', 'run_id',
            'run_attempt', 'harness_sha256', 'inputs'}
SECURITY_PINS = ('inventory_version', 'inventory_sha256', 'base_inventory_sha256', 'checker_sha256')
CHECK = {'item_id', 'case_id', 'mode', 'evidence_location'}
HANDOFF = CHECK | {'source_sha', 'platform', 'run_id', 'run_attempt', 'status', 'reason', 'evidence_digest'}
MAX_INDEX = 1 << 20
REPOSITORY_URL = 'https://github.com/sheeki03/tirith'
API_SOURCES = ('published_api_source_sha256', 'packaged_api_source_sha256')
API_LOCKS = ('published_api_lock_sha256', 'packaged_api_lock_sha256')
API_EDGES = {'supported': {'chrono', 'serde_yaml'}, 'proposed': {'jiff', 'yaml_serde'}}


class Refused(ValueError):
    """Only closed diagnostics, never paths or producer messages, reach CI logs."""
    def __init__(self, reason, status='failed'):
        super().__init__(reason)
        self.status = status


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def digest(value, length=64):
    return type(value) is str and re.fullmatch(f'[0-9a-f]{{{length}}}', value) and int(value, 16)


def decimal(value):
    return type(value) is str and re.fullmatch('[1-9][0-9]{0,18}', value)


def read(path, pin, limit=NATIVE.MAX_REPORT, *, digest_only=False):
    # Walk every ancestor, including the artifact root, without resolving links.
    # Retained local hard links are not downloads and must not qualify as such.
    path = path.absolute()
    NATIVE.regular(Path(path.anchor), path.relative_to(path.anchor), limit)
    info = path.lstat()
    require(info.st_nlink == 1 and info.st_size > 0 and digest(pin), 'unsafe file or invalid digest')
    with path.open('rb') as stream:
        if digest_only:
            require(hashlib.file_digest(stream, 'sha256').hexdigest() == pin, 'retained bytes mismatch')
            return
        data = stream.read(info.st_size + 1)
    require(len(data) == info.st_size and hashlib.sha256(data).hexdigest() == pin, 'retained bytes mismatch')
    return data


def index(path, pin):
    return CONTRACTS.document(read(path, pin, MAX_INDEX))


def keyed(rows, field):
    require(type(rows) is list and rows, 'empty or invalid inventory')
    result = {}
    for row in rows:
        key = row[field]
        require(CONTRACTS.text(key) and key not in result, 'missing or duplicate inventory key')
        result[key] = row
    return result


def require_pins(pins, names):
    require(set(pins) == set(names) and all(map(digest, pins.values())), 'missing or invalid input pins')


def native(root, doc, entry, rows):
    platform = entry['platform']
    group = entry['caller'].removeprefix('native/')
    identity = {k: entry[k] for k in ('platform', 'source_sha', 'run_id', 'run_attempt')}
    fields = {'schema_version', 'scope', 'checks'}
    if group == 'targets':
        fields.add('producer_root_sha256')
    require(platform in ('Linux', 'macOS', 'Windows') and CONTRACTS.PLATFORMS[entry['target']] == platform.lower()
            and set(doc) == fields and doc['scope'] == 'local reports before upload',
            'wrong native host or index')
    cases = NATIVE.inventory(platform)[group]
    require(rows.keys() == cases.keys(), 'wrong native producer group')
    pins = entry['inputs']
    require_pins(pins, {'shell': (), 'unix': ('inventory_sha', 'test_sha'), 'targets': ('inventory_sha', 'test_sha'),
                        'windows': ('inventory_sha', 'test_sha', 'cli_sha'),
                        'hook': ('cli_sha', 'hook_sha256', 'powershell_sha256')}[group])
    for case, names in cases.items():
        row = rows[case]
        mode = 'native'
        if case == 'hook':
            mode = 'noninteractive-only' if platform == 'Windows' else 'noninteractive-and-posix-terminal'
        require(set(row) == HANDOFF | {'repository_url', 'producer', 'report', 'files', 'issues'}
                and row['repository_url'] == REPOSITORY_URL
                and row['item_id'] == 'CI-02' and row['mode'] == mode and row['producer'] == 'success'
                and row['report'] == 'valid' and row['reason'] == 'ok' and row['issues'] == {}
                and row['evidence_location'] == names[0] and row['evidence_digest'] == row['files'][names[0]]
                and set(row['files']) == set(names), 'unqualified native producer or wrong evidence set')
        documents, digests = [], {}
        for name in names:
            digests[name] = row['files'][name]
            data = read(root / name, digests[name], digest_only=case == 'unix_inventory')
            if data is not None:
                NATIVE.append_document(documents, case, name, data)
        origin = NATIVE.retained_target_root(documents, identity, doc['producer_root_sha256']) if case == 'targets' else root
        require(NATIVE.validate(case, documents, digests, identity, pins, origin) == 'valid', 'invalid native witness')
        if case == 'private_env':
            observations = documents[0]['observed_events']
            require(len({row['fixture_root'] for row in observations}) == len(observations)
                    and all(row['name'] == process['name'] for row, process in
                            zip(observations, documents[0]['native_processes'], strict=True)),
                    'duplicate or unpaired shell observations')
        if case in ('coordination', 'targets', 'hook'):
            report = documents[0]
            require(type(report['schema_version']) is int and report['schema_version'] == 1, 'wrong report schema')
            if case == 'targets' and platform == 'Windows':
                harness = report['controller']['sha256']
            else:
                harness = report['harness_sha256']
            require(harness == entry['harness_sha256'], 'wrong native harness')
        if case == 'hook':
            require(all(report[key] == pins[key] for key in ('hook_sha256', 'powershell_sha256')), 'wrong hook inputs')


def security_subject(entry):
    pins = entry['inputs']
    require(entry['platform'] == entry['target'] and entry['platform'] in CONTRACTS.PLATFORMS
            and re.fullmatch(r'rustc [0-9]+\.[0-9]+\.[0-9]+[^\r\n]*', entry['toolchain'])
            and CONTRACTS.positive(pins['inventory_version']) and pins['inventory_version'] >= 2
            and all(CONTRACTS.positive(int(entry[key])) for key in ('run_id', 'run_attempt')),
            'wrong security host, run or inventory')
    subject = {key: entry[key] for key in ('source_sha', 'workflow_sha', 'version', 'platform', 'toolchain', 'lock_sha256')}
    subject.update(scope=entry['caller'], review_state='reviewed', run_id=int(entry['run_id']),
                   run_attempt=int(entry['run_attempt']))
    for key in SECURITY_PINS:
        subject[key] = pins[key]
    return subject


def paired_security_receipt(directory, first, second):
    # In addition to the run-wide review, these two indexes share one Linux build and upload.
    require({first['caller'], second['caller']} == {'decisions', 'callers'}
            and all(item['index'] == f"{directory}/{item['caller']}/index.json" for item in (first, second))
            and CONTRACTS.PLATFORMS[first['platform']] == 'linux'
            and all(first[k] == second[k] for k in ('platform', 'target', 'toolchain', 'run_id'))
            and first['index_sha256'] != second['index_sha256']
            and CONTRACTS.canonical(first['upload']) == CONTRACTS.canonical(second['upload']),
            'invalid shared security upload')


def callers(root, doc, entry, rows):
    subject = security_subject(entry)
    pins = entry['inputs']
    args = argparse.Namespace(platform=entry['platform'], scope='callers', output_dir=root, bootstrap=False, case_id=None)
    applicable, excluded = CONTRACTS.select_callers(args)
    args.case_id = [case['case_id'] for case in entry['records']]
    selected, explicit = CONTRACTS.select_callers(args)
    # A separately pinned historic selection cannot attest to later additions
    # or even claim to have considered their platform exclusions.
    historical = CONTRACTS.HISTORICAL_CALLERS.get(subject['inventory_version'])
    if historical is not None:
        require(rows.keys() <= historical, 'caller absent from reviewed register')
        explicit = {key: reason for key, reason in explicit.items() if key in historical}
        excluded = {key: reason for key, reason in excluded.items() if key in historical}
        complete = rows.keys() == historical - excluded.keys()
    else:
        complete = selected == applicable
    require(doc['excluded'] == explicit or (complete and doc['excluded'] == excluded), 'wrong caller exclusions')
    required = {'inventory_sha256', 'base_inventory_sha256', 'checker_sha256', 'cargo_messages_sha256', 'pending_sha256'}
    if CONTRACTS.CLI_CONSUMERS.intersection(selected):
        required.add('runtime_sha256')
    require_pins({k: v for k, v in pins.items() if k not in ('inventory_version', 'targets')}, required)
    require(pins['targets'].keys() == selected.keys(), 'wrong caller target set')
    subject.update(cargo_messages_sha256=pins['cargo_messages_sha256'],
                   selection_sha256=CONTRACTS.sha(CONTRACTS.canonical(selected)))
    bindings = {}
    for key in selected:
        target = CONTRACTS.TARGETS[key]
        images = pins['targets'][key]
        require_pins(images, ('binary_sha256', 'harness_sha256'))
        bindings[key] = dict(subject, **images, package=target.package, target_kind=target.kind, target_name=target.name,
                             runtime_sha256=pins['runtime_sha256'] if key in CONTRACTS.CLI_CONSUMERS else None)
        NATIVE.regular(root, key + '.json', 2 * CONTRACTS.MAX_LISTING)
    harnesses = {key: binding['harness_sha256'] for key, binding in bindings.items()}
    require(CONTRACTS.sha(CONTRACTS.canonical(harnesses)) == entry['harness_sha256'], 'wrong caller harnesses')
    pending = doc['pending']
    require(type(pending) is list and all(CONTRACTS.text(name) for name in pending)
            and pending == sorted(set(pending)) and not rows.keys() & set(pending)
            and CONTRACTS.sha(CONTRACTS.canonical(pending)) == pins['pending_sha256'], 'wrong pending register')
    # Replay only the selected exact tests against the separately pinned build.
    # No Cargo executable, checkout path or selector comes from an observation.
    records = CONTRACTS.caller_observations(args, selected, bindings)
    expected = CONTRACTS.report_for(args, subject, records)
    expected.update(excluded=doc['excluded'], register_status='incomplete', pending=pending)
    require(expected['status'] == 'passed' and CONTRACTS.canonical(doc) == CONTRACTS.canonical(expected),
            'wrong caller observations')


def decisions(root, doc, entry, rows):
    require(set(doc) == {'schema_version', 'scope', 'review_state', 'status', 'reason', 'records'}
            and doc['scope'] == 'decisions' and doc['review_state'] == 'reviewed' and doc['status'] == 'passed'
            and doc['reason'] == '' and entry['platform'] == entry['target']
            and CONTRACTS.PLATFORMS[entry['platform']] != 'windows', 'unqualified decisions scope')
    pins = entry['inputs']
    require_pins({k: v for k, v in pins.items() if k != 'inventory_version'},
                 ('inventory_sha256', 'base_inventory_sha256', 'binary_sha256', 'checker_sha256',
                  'runner_sha256', 'snapshot_sha256', 'mutations_sha256'))
    subject = security_subject(entry)
    subject.update(binary_sha256=pins['binary_sha256'], harness_sha256=entry['harness_sha256'])
    plan = CONTRACTS.mutation_plan()
    require(rows.keys() == CONTRACTS.DECISIONS.keys() | plan.keys(), 'incomplete decision inventory')
    report = CONTRACTS.document(read(root / 'mutations.json', pins['mutations_sha256'], CONTRACTS.MAX_BYTES))
    CONTRACTS.check_mutations(report, subject, pins['runner_sha256'], pins['snapshot_sha256'])
    for name, (_, count, _) in CONTRACTS.DECISIONS.items():
        row = rows[name]
        location = name + '.json'
        raw = read(root / location, row['evidence_digest'], CONTRACTS.MAX_BYTES)
        witness = CONTRACTS.document(raw)
        require(set(witness) == {'case_id', 'subject', 'listing', 'execution'}
                and witness['case_id'] == name and CONTRACTS.canonical(witness['subject']) == CONTRACTS.canonical(subject)
                and CONTRACTS.assess(name, witness['listing'], witness['execution']) == ('passed', '', count),
                'wrong decision witness')
        expected = CONTRACTS.record(subject, name, 'libtest', count, 'passed', '', location, raw, count)
        require(CONTRACTS.canonical(row) == CONTRACTS.canonical(expected), 'wrong decision record')
    for mutation in report['mutations']:
        name = mutation['mutation_id']
        case = plan[name]
        control = next(row for row in report['controls'] if row['case_id'] == case)
        expected = CONTRACTS.record(subject, case, 'mutation', 1, 'passed', '', 'mutations.json', exercised=1)
        expected.update(case_id=name, control_case_id=case, evidence_digest=pins['mutations_sha256'],
                        binary_sha256=mutation['binary_sha256'], control_binary_sha256=control['binary_sha256'],
                        runner_sha256=pins['runner_sha256'], witnesses={name: 1})
        require(CONTRACTS.canonical(rows[name]) == CONTRACTS.canonical(expected), 'wrong mutation record')


def policy_reviews(parity, detail):
    def day(value):
        parsed = date.fromisoformat(value)
        require(parsed.isoformat() == value, 'invalid policy review date')
        return parsed

    ids = parity['ids']
    require(set(parity) == {'ids'} and type(ids) is list
            and all(type(item) is str and re.fullmatch(HEALTH.ADVISORY, item) for item in ids), 'wrong parity witness')
    notes = detail['reviews']
    require(set(detail) == {'as_of_utc', 'reviews', 'missing', 'errors'} and detail['missing'] == detail['errors'] == []
            and type(notes) is dict and len(ids) == len(notes) and notes.keys() == set(ids), 'incomplete policy reviews')
    # Deadlines are inclusive at observation, not at download or replay.
    observed = day(detail['as_of_utc'])
    for note in notes.values():
        require(type(note) is dict and set(note) == {'review_by', 'reason'} and CONTRACTS.text(note['reason'])
                and day(note['review_by']) >= observed, 'invalid or expired policy review')


def compiler_floor(mode, toolchain, tools):
    require(set(tools) == {'rustc', 'cargo', 'target'} and HEALTH.matches_floor(mode, toolchain, tools),
            'wrong dependency compiler floor')


def msrv_subject(workspace, version, toolchain, tools, pins):
    compiler_floor('msrv', toolchain, tools)
    graph = pins['api_graph']
    require(graph == 'proposed' and pins['package_toolchain'] == HEALTH.PACKAGE_TOOLCHAIN
            and pins['published_api_source_sha256'] != pins['packaged_api_source_sha256'],
            'wrong API consumer selection or packager')
    # The supported lock can include Jiff transitively. Only the reviewed
    # workspace core's own dependencies identify its public clock and YAML API.
    core, = (item for item in tomllib.loads(workspace.decode())['package'] if item['name'] == 'tirith-core')
    require(core['version'] == version and 'source' not in core and 'checksum' not in core
            and type(core['dependencies']) is list, 'wrong workspace core')
    edges = {edge.partition(' ')[0] for edge in core['dependencies']}
    require(edges & (API_EDGES['supported'] | API_EDGES['proposed']) == API_EDGES[graph], 'wrong workspace API graph')


def passed_commands(detail):
    commands = detail['commands']
    require(NATIVE.records(commands) and all(set(c) == {'argv', 'exit_code', 'output'}
            and type(c['output']) is str and type(c['exit_code']) is int and c['exit_code'] == 0
            for c in commands), 'failed dependency command')
    return commands


def consumer(root, name, detail, candidate_version, toolchain, pins):
    commands = passed_commands(detail)
    argv = [['cargo', '+' + toolchain, 'generate-lockfile'], ['cargo', '+' + toolchain, *HEALTH.LIBRARY_CHECK]]
    if name == 'packaged':
        version, graph = candidate_version, pins['api_graph']
        core_sha, cli_sha = pins['package_sha256'], pins['cli_package_sha256']
        require(detail['package_sha256'] == core_sha, 'wrong candidate package digest')
        argv.insert(0, ['cargo', '+' + pins['package_toolchain'], 'package', '--locked',
                        '--no-verify', '--package', 'tirith-core'])
    else:
        version, graph = HEALTH.PUBLISHED_CORE, 'published'
        core_sha, cli_sha = HEALTH.PUBLISHED_CORE_SHA256, HEALTH.PUBLISHED_CLI_SHA256
        require(detail['package_sha256'] is None, 'unexpected local package')
    require([command['argv'] for command in commands] == argv and detail['core_version'] == version
            and all(len(command['output'].encode()) <= HEALTH.MAX_LOG for command in commands),
            'wrong consumer command, output or version')
    lock = detail['resolved_lock']
    require(lock['path'] == name + '.Cargo.lock', 'wrong resolved lock path')
    path = root / lock['path']
    read(path, lock['sha256'], HEALTH.MAX_LOCK, digest_only=True)
    package = core_sha if name == 'packaged' else None
    require(detail['core'] == HEALTH.registry_identity(path, version, package), 'wrong resolved consumer')
    artifacts = HEALTH.locked_artifacts(commands[-1]['output'], HEALTH.lock_packages(path), 'downstream')
    features = HEALTH.compiled_features(artifacts, version, detail['core']['source'], 'downstream')
    require(detail['features'] == features, 'wrong downstream feature evidence')
    HEALTH.check_cli_evidence(root, name, detail, version, toolchain, pins['package_toolchain'], core_sha, cli_sha)
    HEALTH.check_api_evidence(root, name, detail, version, toolchain, core_sha, pins[name + '_api_source_sha256'], graph)


def observe_msrv(argv):
    """CI only: replay both rows against the checked-out subject and a separate offline package build."""
    parser = argparse.ArgumentParser(description=observe_msrv.__doc__, allow_abbrev=False)
    for name in ('evidence', 'archives'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('toolchain', 'packager', 'published-api-source-sha256', 'packaged-api-source-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--api-graph', choices=API_EDGES, required=True)
    args = parser.parse_args(argv)
    try:
        root = args.evidence.absolute()
        doc = CONTRACTS.document(HEALTH.bounded_file(root / 'index.json', MAX_INDEX).read_bytes())
        rows = keyed(doc['records'], 'case_id')
        with HEALTH.bounded_file(HEALTH.ROOT / 'Cargo.toml', MAX_INDEX).open('rb') as stream:
            version = tomllib.load(stream)['workspace']['package']['version']
        require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.+-]+)?', version), 'invalid version')
        pins = dict(api_graph=args.api_graph, package_toolchain=args.packager,
                    published_api_source_sha256=args.published_api_source_sha256,
                    packaged_api_source_sha256=args.packaged_api_source_sha256)
        for package, key in (('tirith-core', 'package_sha256'), ('tirith', 'cli_package_sha256')):
            archive = args.archives / f'{package}-{version}.crate'
            pins[key] = HEALTH.sha256(HEALTH.bounded_file(archive, HEALTH.MAX_CRATE))
        workspace_sha = HEALTH.sha256(HEALTH.bounded_file(HEALTH.ROOT / 'Cargo.lock', HEALTH.MAX_LOCK))
        require(doc['locks']['Cargo.lock'] == dict(path='workspace.Cargo.lock', sha256=workspace_sha),
                'wrong workspace lock')
        msrv_subject(read(root / 'workspace.Cargo.lock', workspace_sha, HEALTH.MAX_LOCK), version,
                     args.toolchain, doc['tools'], pins)
        lane = 'msrv-' + args.toolchain
        checks = (*HEALTH.COMMANDS['msrv'], 'lock-integrity', 'published', 'packaged')
        require('historical' not in doc and rows.keys() == {lane + '/' + name for name in checks},
                'wrong candidate lane')
        for name in ('published', 'packaged'):
            row = rows[lane + '/' + name]
            require(row['status'] == 'passed' and row['mode'] == lane and row['evidence_location'] == name + '.json',
                    'unqualified consumer')
            detail = CONTRACTS.document(read(root / row['evidence_location'], row['evidence_digest']))
            consumer(root, name, detail, version, args.toolchain, pins)
    except NATIVE.BAD_DATA + (IndexError, StopIteration):
        print('invalid or missing MSRV consumer observations', file=sys.stderr)
        return 1
    return 0


def dependency(root, doc, entry, rows):
    lane = entry['caller'].removeprefix('dependency/')
    mode, _, toolchain = lane.partition('-')
    pins = entry['inputs']
    required = {'workflow_sha256', 'fuzz_lock_sha256'}
    fixed = {}
    fields = {'schema_version', 'records', 'harness_sha256', 'workflow_sha256', 'python', 'locks'}
    host = CONTRACTS.PLATFORMS[entry['target']]
    arch = entry['target'].partition('-')[0]
    system = {'linux': 'Linux', 'macos': 'Darwin', 'windows': 'Windows'}[host]
    machine = {'macos': 'arm64' if arch == 'aarch64' else arch, 'windows': 'AMD64'}.get(host, arch)
    require(entry['platform'] == f'{system}-{machine}', 'wrong dependency platform')
    if mode == 'policy':
        fields.add('policy_sha256')
        required.update(('deny_sha256', 'audit_sha256'))
        require(lane == 'policy' and doc['policy_sha256'] == {'deny': pins['deny_sha256'], 'audit': pins['audit_sha256']}
                and entry['toolchain'] == 'Python ' + doc['python'], 'wrong advisory policy inputs')
        checks = {'parity', 'reviews'}
    else:
        fields.add('tools')
        tools = doc['tools']
        lines = tools['rustc'].splitlines()
        require(toolchain and entry['target'] == tools['target'] and entry['toolchain'] == lines[0]
                and [line for line in lines if line.startswith('host: ')] == ['host: ' + entry['target']]
                and CONTRACTS.text(tools['cargo']), 'wrong dependency toolchain')
        if mode == 'deny':
            required.add('cargo_deny_sha256')
            require(tools['cargo_deny_sha256'] == pins['cargo_deny_sha256'], 'wrong cargo-deny')
        checks = set(HEALTH.COMMANDS[mode]) | {'lock-integrity'}
        if mode == 'msrv':
            checks.update(('published', 'packaged'))
        elif mode == 'historical':
            compiler_floor(mode, toolchain, tools)
            # The comparator is an additional input, never the dispatch subject
            # or a substitute for either candidate lock in lock-integrity.json.
            fields.add('historical')
            history = HEALTH.HISTORICAL
            require(doc['historical'] == history and history['source_sha'] != entry['source_sha'],
                    'wrong historical workspace or exclusions')
            fixed.update(historical_source_sha=history['source_sha'],
                         historical_lock_sha256=history['locks']['Cargo.lock']['sha256'],
                         historical_fuzz_lock_sha256=history['locks']['fuzz/Cargo.lock']['sha256'])
            for lock in history['locks'].values():
                read(root / lock['path'], lock['sha256'], digest_only=True)
    if mode == 'msrv':
        require_pins({k: v for k, v in pins.items() if k not in ('package_toolchain', 'api_graph')},
                     required | {'package_sha256', 'cli_package_sha256', *API_SOURCES, *API_LOCKS})
    elif mode == 'release':
        require_pins({k: v for k, v in pins.items() if k != 'binaries'}, required | {'package_sha256'})
        require_pins(pins['binaries'], ('tirith', 'tirith-threatdb-compile', 'tirith-package-approval-authority'))
    else:
        require(all(pins.get(k) == v for k, v in fixed.items()), 'wrong dependency floor inputs')
        require_pins({k: v for k, v in pins.items() if k not in fixed}, required)
    require(set(doc) == fields
            and rows.keys() == {lane + '/' + name for name in checks} and doc['harness_sha256'] == entry['harness_sha256']
            and doc['workflow_sha256'] == pins['workflow_sha256'], 'wrong dependency lane')
    locks = {'Cargo.lock': {'path': 'workspace.Cargo.lock', 'sha256': entry['lock_sha256']},
             'fuzz/Cargo.lock': {'path': 'fuzz.Cargo.lock', 'sha256': pins['fuzz_lock_sha256']}}
    require(doc['locks'] == locks, 'wrong dependency graphs')
    for key, lock in locks.items():
        if mode == 'msrv' and key == 'Cargo.lock':
            workspace = read(root / lock['path'], lock['sha256'], HEALTH.MAX_LOCK)
            msrv_subject(workspace, entry['version'], toolchain, tools, pins)
        else:
            read(root / lock['path'], lock['sha256'], digest_only=True)

    def witness(name):
        row = rows[lane + '/' + name]
        location = name + '.json'
        require(set(row) == HANDOFF and row['mode'] == lane and row['item_id'] == ('29' if mode in ('policy', 'deny') else '22')
                and row['evidence_location'] == location and CONTRACTS.text(row['reason']), 'wrong dependency record')
        return CONTRACTS.document(read(root / location, row['evidence_digest']))

    if mode == 'policy':
        policy_reviews(witness('parity'), witness('reviews'))
        return
    for name in checks:
        detail = witness(name)
        if name == 'lock-integrity':
            require(detail == locks, 'wrong lock witness')
        elif name in ('published', 'packaged'):
            require(detail['api']['resolved_lock']['sha256'] == pins[name + '_api_lock_sha256'],
                    'wrong reviewed API lock')
            consumer(root, name, detail, entry['version'], toolchain, pins)
        else:
            commands = passed_commands(detail)
            if name in HEALTH.COMMANDS[mode]:
                if mode in HEALTH.FLOORS:
                    require(set(detail) == {'commands'}, 'wrong locked workspace witness')
                command = HEALTH.COMMANDS[mode][name].split()
                argv = ['cargo-deny', *command[1:]] if mode == 'deny' else ['cargo', '+' + toolchain, *command]
                require(len(commands) == 1 and commands[0]['argv'] == argv, 'wrong dependency command')
            if name == 'cli':
                require(detail['matched_workspace_versions'] == {'cli': entry['version'], 'core': entry['version']},
                        'wrong dependency workspace version')
                require(detail['binaries'] == pins['binaries'], 'wrong release binary identities')
            elif name == 'core-package':
                require(detail['package_sha256'] == pins['package_sha256'], 'wrong release package identity')


def check(args):
    root = args.evidence.absolute()
    for path in (args.inventory, args.index):
        require(not path.absolute().is_relative_to(root), 'control input inside evidence tree')
    expected = index(args.inventory, args.inventory_sha256)
    observed = index(args.index, args.index_sha256)
    require(set(expected) == HEADER | {'artifacts'} and set(observed) == set(expected) | {'inventory_sha256'}
            and observed['inventory_sha256'] == args.inventory_sha256
            and type(expected['schema_version']) is int and expected['schema_version'] == 1
            and expected['scope'] == args.scope and CONTRACTS.text(args.scope)
            and digest(args.source_sha, 40) and expected['source_sha'] == args.source_sha
            and digest(expected['lock_sha256']) and CONTRACTS.text(expected['version'])
            and all(type(observed[k]) is type(expected[k]) and observed[k] == expected[k] for k in HEADER),
            'wrong subject, schema or reviewed scope')
    required = keyed(expected['artifacts'], 'index')
    received = keyed(observed['artifacts'], 'index')
    require(required.keys() == received.keys(), 'missing or unexpected producer index')
    seen, uploads = set(), set()
    attempts, directories, reviews, dependency_pins = {}, {}, {}, {}
    for path, entry in required.items():
        receipt = received[path]
        require(set(entry) == BINDINGS | {'records'}
                and set(receipt) == BINDINGS | {'job', 'verification', 'upload', 'index_sha256'}
                and all(CONTRACTS.text(entry[k]) for k in BINDINGS - {'inputs'}) and type(entry['inputs']) is dict
                and digest(entry['workflow_sha'], 40) and digest(entry['harness_sha256'])
                and decimal(entry['run_id']) and decimal(entry['run_attempt'])
                and all(CONTRACTS.canonical(entry[k]) == CONTRACTS.canonical(receipt[k]) for k in BINDINGS),
                'wrong caller, attempt or build inputs')
        require(attempts.setdefault(entry['run_id'], entry['run_attempt']) == entry['run_attempt'],
                'mixed attempts for one run')
        require(re.fullmatch(r'(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*(?<!\.)/)+index\.json', path),
                'invalid artifact path')
        for stage in ('job', 'verification'):
            outcome = receipt[stage]
            if outcome != 'success':
                status = {'skipped': 'skipped', 'cancelled': 'incomplete'}.get(outcome, 'failed')
                raise Refused(f'producer {stage} did not pass', status)
        directory = path.partition('/')[0]
        first = directories.get(directory.lower())
        if first is not None:
            paired_security_receipt(directory, first, receipt)
        else:
            upload = receipt['upload']
            run_url = f"{REPOSITORY_URL}/actions/runs/{entry['run_id']}"
            if type(upload) is not dict or NATIVE.upload_status(receipt, 'upload', run_url, uploads) != 'success':
                raise Refused('missing or invalid retention receipt', 'missing_evidence')
            directories[directory.lower()] = receipt
        doc = index(root / path, receipt['index_sha256'])
        require(type(doc['schema_version']) is int and doc['schema_version'] == 1, 'wrong producer schema')
        caller = entry['caller']
        if caller.startswith('native/'):
            validate, field = native, 'checks'
        elif caller == 'decisions':
            validate, field = decisions, 'records'
        elif caller == 'callers':
            validate, field = callers, 'records'
        elif caller.startswith('dependency/'):
            validate, field = dependency, 'records'
            # One reviewed source, version and lock, even when compiled in separate runs.
            for key in ('package_sha256', 'cli_package_sha256', 'api_graph', *API_SOURCES):
                if key in entry['inputs']:
                    pin = entry['inputs'][key]
                    require(dependency_pins.setdefault(key, pin) == pin, 'conflicting dependency input pins')
        else:
            raise Refused('unsupported caller')
        security = caller in ('decisions', 'callers')
        rows = keyed(doc[field], 'case_id')
        cases = keyed(entry['records'], 'case_id')
        require(rows.keys() == cases.keys(), 'missing or unexpected case')
        for case, spec in cases.items():
            row = rows[case]
            require(set(spec) == CHECK and all(CONTRACTS.text(v) for v in spec.values())
                    and all(row[k] == v for k, v in spec.items()) and row['source_sha'] == args.source_sha
                    and row['platform'] == entry['platform'] and row['status'] in CONTRACTS.STATUSES
                    and (security or all(row[k] == entry[k] for k in ('run_id', 'run_attempt'))),
                    'wrong, stale or unqualified check')
            if row['status'] != 'passed':
                raise Refused('required check did not pass', row['status'])
            key = (caller, spec['item_id'], case, entry['platform'], spec['mode'])
            require(key not in seen, 'duplicate check across uploads')
            seen.add(key)
        if security:
            review = (entry['workflow_sha'], *(entry['inputs'][key] for key in SECURITY_PINS))
            require(reviews.setdefault(entry['run_id'], review) == review, 'inconsistent security review for one run')
        validate((root / path).parent, doc, {**entry, **{k: expected[k] for k in HEADER}}, rows)
    return len(seen)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     allow_abbrev=False)
    for name in ('inventory', 'index', 'evidence'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('inventory-sha256', 'index-sha256', 'source-sha', 'scope'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    try:
        count = check(args)
    except FileNotFoundError:
        result = {'status': 'missing_evidence', 'reason': 'required file absent'}
    except Refused as error:
        result = {'status': error.status, 'reason': str(error)}
    except NATIVE.InvalidEvidence as error:
        result = {'status': 'failed', 'reason': str(error)}
    except NATIVE.BAD_DATA + (IndexError, StopIteration):
        result = {'status': 'failed', 'reason': 'invalid or unreadable qualification input'}
    else:
        print(json.dumps({'status': 'passed', 'checks': count, 'inventory_sha256': args.inventory_sha256,
                          'scope': args.scope, 'source_sha': args.source_sha,
                          'reason': 'reviewed checks only; no release authorization'}))
        return 0
    print(json.dumps(result), file=sys.stderr)
    return 1


if __name__ == '__main__':
    if sys.argv[1:2] == ['observe-msrv']:
        sys.exit(observe_msrv(sys.argv[2:]))
    sys.exit(main())
