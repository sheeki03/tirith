#!/usr/bin/env python3
"""Exercise the embedded dashboard against an actual candidate in isolated roots.

Requires Python Playwright and its Chromium runtime. No user policy, trust store,
project content or audit history is read or changed by the fixture environment.
"""
if not __debug__:
    raise RuntimeError("qualification assertions require Python without -O/PYTHONOPTIMIZE")

import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

from playwright.sync_api import sync_playwright


NATIVE_PATH = Path(__file__).resolve().parents[1] / "tools/qualification/mixed_audit_native.py"
NATIVE_SHA256 = "eafcfafdc0d08ac0c0b77f8486b4dbe483fa9b3da4f9fbfcacc0f4356f222496"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def native_helper():
    assert digest(NATIVE_PATH) == NATIVE_SHA256, "native owner helper changed before load"
    spec = importlib.util.spec_from_file_location("control_browser_native", NATIVE_PATH)
    native = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(native)
    assert digest(NATIVE_PATH) == NATIVE_SHA256, "native owner helper changed during load"
    native.require_process_observation()
    return native


def safe_diagnostic(error, authentication):
    message = str(error)
    for secret in authentication[1:] if authentication else ():
        if secret:
            message = message.replace(secret, "[withheld]")
    return message[:4096]


_JOURNEY = None


@contextmanager
def journey_deadline(seconds):
    global _JOURNEY
    assert _JOURNEY is None, "another journey owns the process deadline"
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), "an existing alarm owns this process"
    assert signal.SIGALRM not in signal.pthread_sigmask(signal.SIG_BLOCK, set()), \
        "journey deadline requires an initially unblocked SIGALRM"
    previous = signal.getsignal(signal.SIGALRM)
    state = {"depth": 0, "expired": False, "deadline": time.monotonic() + seconds}

    def expired(signum, frame):
        state["expired"] = True
        if state["depth"] == 0:
            raise TimeoutError(f"browser journey exceeded its {seconds} second deadline")
        # No exception until the constructor's actual owned handle is retained.

    _JOURNEY = state
    try:
        signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
        finally:
            _JOURNEY = None
            signal.signal(signal.SIGALRM, previous)


@contextmanager
def retain_spawn():
    """Defer our timer's exception until the caller retains the new Job.

    The one-shot timer keeps running; neither its interval nor the child's
    signal mask changes. This is not a pre-spawn watchdog: if construction
    stalls, expiry is raised as soon as it returns and the handle is retained.
    """
    state = _JOURNEY
    if state is None:
        assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), \
            "cannot protect acquisition from an unmanaged timer"
        yield
        return
    state["depth"] += 1
    try:
        yield
    finally:
        state["depth"] -= 1
        if state["depth"] == 0 and (state["expired"] or time.monotonic() >= state["deadline"]):
            raise TimeoutError("journey deadline expired while retaining an owned process")


@contextmanager
def retained_fixture_directory(report, prefix, directory=None):
    """A failed journey must keep its files even when cleanup was successful."""
    root = Path(tempfile.mkdtemp(prefix=prefix, dir=directory)).resolve()
    report.update(fixture_root=str(root), fixture_retained=True)
    try:
        yield root
    finally:
        service = report.get("owned_service") or {}
        if report.get("passed") and service.get("exit") == 0 and service.get("failure") is None \
                and service.get("cleanup") and all(service["cleanup"].values()) \
                and all(all(row["cleanup"].values()) for row in report.get("cli_observations", [])):
            shutil.rmtree(root)
            report["fixture_retained"] = False


def read_discovery(path, job, startup_id, binary_sha256, project):
    # The record is authentication evidence, never authority to signal a PID.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        assert stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
        assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
        body = source.read(16385)
    assert len(body) <= 16384, "discovery record exceeds its bound"
    record = json.loads(body)
    assert type(record["protocol"]) is int and record["protocol"] == 1
    assert type(record["pid"]) is int and record["pid"] == job.process.pid
    assert record["startup_id"] == startup_id
    assert record["binary_sha256"] == binary_sha256 and record["cwd"] == str(project)
    assert type(record["port"]) is int and 0 < record["port"] < 65536
    assert str(uuid.UUID(record["service_id"])) == record["service_id"]
    assert len(record["token"]) == 64 and all(c in "0123456789abcdef" for c in record["token"])
    assert job.process.poll() is None, "owned service exited before discovery validation"
    return record


def await_discovery(path, job, startup_id, binary_sha256, project):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        assert job.process.poll() is None, "owned control-serve exited during startup"
        try:
            return read_discovery(path, job, startup_id, binary_sha256, project)
        except FileNotFoundError:
            time.sleep(0.025)
    raise TimeoutError("owned control-serve did not publish private discovery")


def verify_launch(launch, record):
    # The launch URL carries a fresh single-use sign-in code, never the
    # reusable service credential from the private record.
    prefix = f"http://127.0.0.1:{record['port']}/#code="
    assert launch["kind"] == "dashboard_launch" and launch["service_id"] == record["service_id"]
    url = launch["url"]
    assert type(url) is str and url.startswith(prefix), "launcher did not reuse the owned service"
    code = url[len(prefix):]
    assert len(code) == 64 and all(c in "0123456789abcdef" for c in code), "launch URL lacks a sign-in code"
    assert code != record["token"] and record["token"] not in url, "launch URL exposes the service credential"
    assert launch["browser_opened"] is False and launch["protection_changed"] is False


def reuse_owned_service(cli, record):
    # Without require-service-id the public launcher may detach a replacement
    # if our retained service exits during the probe. This path must only reuse.
    launch = cli("dashboard", "--no-browser", "--json",
                 "--require-service-id", record["service_id"])
    verify_launch(launch, record)
    return launch


def process_observation(row):
    # In particular, launcher stdout contains a bearer URL and is not retained.
    return {key: row[key] for key in ("name", "pid", "exit", "failure", "cleanup",
                                    "group_observation", "elapsed_seconds")}


def finish_owned(native, job):
    # Job.finish allocates its selector before its try/finally. Retain cleanup
    # even if that allocation (or another pre-drain operation) fails.
    try:
        return native.finish([job])[0]
    finally:
        try:
            job.kill()
        finally:
            for name in ("stdout", "stderr"):
                getattr(job.process, name).close()


def owned_cli(native, name, argv, project, env, report, timeout=40):
    job = None
    try:
        with retain_spawn():
            job = native.Job(name, argv, project, env, timeout=timeout)
        return finish_owned(native, job)
    except BaseException:
        # A deferred constructor expiry may be raised before finish starts.
        if job is not None and not job.cleanup_attempted:
            job.failure = job.failure or "cli-interrupted"
            job.kill()
            finish_owned(native, job)
        raise
    finally:
        if job is not None:
            report["cli_observations"].append(process_observation(job.result()))


class BrowserOwner:
    def __init__(self, native, binary, root, report, seconds):
        self.native, self.binary, self.root, self.report = native, binary, root, report
        self.seconds, self.service, self.authentication = seconds, None, None

    def cli(self, project, env, *args, timeout=40):
        row = owned_cli(self.native, "browser-cli", [str(self.binary), *args], project, env,
                        self.report, timeout=timeout)
        assert row["failure"] is None and row["exit"] == 0, "candidate CLI failed"
        assert all(row["cleanup"].values()), "candidate CLI cleanup incomplete"
        return row["stdout"]

    def launch(self, project, env):
        assert self.service is None, "this journey already owns a service"
        startup_id = str(uuid.uuid4())
        self.report["service_startup"] = {"startup_id": startup_id,
            "binary_sha256": self.report["binary_sha256"], "cwd": str(project)}
        with retain_spawn():
            self.service = self.native.Job("browser-control-serve",
                [str(self.binary), "dashboard", "control-serve", "--startup-id", startup_id],
                project, env, timeout=self.seconds + 30)
            self.report["service_startup"]["owned_pid"] = self.service.process.pid
        discovery = self.root / "state/tirith/control/v1/service.json"
        record = await_discovery(discovery, self.service, startup_id,
                                 self.report["binary_sha256"], project)
        origin, token = f"http://127.0.0.1:{record['port']}", record["token"]
        self.authentication = (origin, token, None)
        csrf = request(origin, token, "", "/api/session")["csrf"]
        assert isinstance(csrf, str) and csrf, "service did not return CSRF authentication"
        self.authentication = (origin, token, csrf)
        self.report["service_identity"] = {key: record[key] for key in
            ("protocol", "pid", "startup_id", "service_id", "binary_sha256")}
        launch = reuse_owned_service(
            lambda *args: json.loads(self.cli(project, env, *args, timeout=45)), record)
        assert read_discovery(discovery, self.service, startup_id,
                              self.report["binary_sha256"], project) == record
        self.report["checks"].append("launcher_reuses_owned_service_and_startup_identity")
        return launch, origin, token, csrf

    def finish(self):
        job = self.service
        if job is None:
            return
        try:
            # This separate bound runs after the UI alarm has been disarmed.
            with journey_deadline(15):
                assert job.process.poll() is None, "owned service exited before requested quiesce"
                assert self.authentication, "startup failed before service authentication"
                origin, token, csrf = self.authentication
                if csrf is None:
                    csrf = request(origin, token, "", "/api/session")["csrf"]
                response = request(origin, token, csrf, "/api/quiesce", {})
                assert response["state"] == "draining" and response["new_mutations_accepted"] is False
                self.report["quiesce_response"] = {key: response[key] for key in
                                                    ("state", "new_mutations_accepted")}
        except BaseException as error:
            self.report["shutdown_error"] = safe_diagnostic(error, self.authentication)
            job.failure = job.failure or "service-quiesce"
            job.kill()  # Authority is the retained child, never the discovery PID.
        finally:
            job.timeout = min(job.timeout, time.monotonic() - job.started + 12)
            try:
                row = finish_owned(self.native, job)
            finally:
                self.report["owned_service"] = process_observation(job.result())
        assert row["failure"] is None and row["exit"] == 0, "owned service did not exit gracefully"
        assert all(row["cleanup"].values()), "owned service cleanup incomplete"
        self.report["checks"].append("owned_service_exited_and_original_group_cleanup_observed")


@contextmanager
def browser_fixture(binary, output, report, prefix, seconds):
    output.mkdir(parents=True, exist_ok=False)
    report.update(passed=False, cli_observations=[], native_helper_sha256=NATIVE_SHA256,
                  fixture_retained=False, journey_deadline_seconds=seconds,
                  deadline_semantics="constructor expiry deferred until handle retention; no pre-spawn watchdog",
                  cleanup_scope="owned CLI/control-service original groups; no browser process-tree proof")
    owner, error = None, None
    try:
        assert os.name == "posix" and os.geteuid() != 0 and os.geteuid() == os.getuid(), \
            "browser qualification requires a native ordinary POSIX owner"
        native = native_helper()
        root = Path(tempfile.mkdtemp(prefix=prefix, dir=output)).resolve()
        report.update(fixture_root=str(root), fixture_retained=True)
        owner = BrowserOwner(native, binary, root, report, seconds)
        with journey_deadline(seconds):
            yield owner
    except BaseException as caught:
        error = caught
        report["error"] = safe_diagnostic(caught, owner.authentication if owner else None)
    finally:
        if owner:
            try:
                owner.finish()
            except BaseException as caught:
                report["cleanup_error"] = safe_diagnostic(caught, owner.authentication)
                error = error or caught
        try:
            report["binary_unchanged_during_run"] = report["binary_sha256"] == digest(binary)
            report["harness_unchanged_during_run"] = report["harness_sha256"] == digest(Path(__file__))
            report["native_helper_unchanged_during_run"] = digest(NATIVE_PATH) == NATIVE_SHA256
            assert report["binary_unchanged_during_run"] and report["harness_unchanged_during_run"] \
                and report["native_helper_unchanged_during_run"], "qualification inputs changed during run"
            assert owner is not None and owner.service is not None, "no owned service was qualified"
            if error is None:
                # Acknowledgement alone cannot admit fixture removal or success.
                observed = report["owned_service"]
                assert observed["failure"] is None and observed["exit"] == 0
                assert all(observed["cleanup"].values())
                assert all(all(row["cleanup"].values()) for row in report["cli_observations"])
                shutil.rmtree(owner.root)
                report.update(passed=True, fixture_retained=False)
        except BaseException as caught:
            report["admission_error"] = safe_diagnostic(caught, owner.authentication if owner else None)
            error = error or caught
        (output / "browser-results.json").write_text(json.dumps(report, indent=2) + "\n")
    if error is not None:
        raise error


def request(origin, token, csrf, path, body=None):
    headers = {"Authorization": "Bearer " + token}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers.update({"Origin": origin, "X-Tirith-CSRF": csrf, "Content-Type": "application/json"})
    req = urllib.request.Request(origin + path, data=data, headers=headers)
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=40) as response:
        body = response.read(4 * 1024 * 1024 + 1)
        assert len(body) <= 4 * 1024 * 1024, "control response exceeds fixture bound"
        return json.loads(body)


def check_page_states(page):
    """Change single fields of real answers: the page may claim only what they say."""
    changed = {}
    names = {"zsh": "Zsh", "bash": "Bash", "pwsh": "PowerShell 7", "powershell": "Windows PowerShell"}
    watched = ("/api/state", "/api/integrations", "/api/policy", "/api/freshness", "/api/plans")

    def matches(url):
        return urllib.parse.urlsplit(url).path in watched

    def answer(route):
        path = urllib.parse.urlsplit(route.request.url).path
        if path == "/api/plans":
            route.fulfill(status=409, content_type="application/json",
                          body=json.dumps({"error": "fixture refusal", "diagnostics": ["fixture reason"]}))
            return
        response = route.fetch(timeout=40000)
        route.fulfill(response=response, body=json.dumps({**response.json(), **changed.get(path, {})}))

    def shell(name, state="set_up", reach="blocks", **fields):
        command = None if state == "set_up" else f"tirith setup shell --shell {name}"
        return {"shell": name, "name": names[name], "usual": False, "state": state, "reach": reach, "command": command, **fields}

    def show(shells, terminals=0, policy=None, freshness=None, view="Overview", **state):
        count = None if terminals is None else {"current": terminals, "stale": 0, "more_possible": False}
        state = {"shells": shells, "terminals": count, **state}
        changed.update({"/api/state": state, "/api/integrations": state, "/api/policy": policy or {}, "/api/freshness": freshness or {}})
        page.get_by_role("button", name=view, exact=True).click()
        page.locator('#content[aria-busy="false"]').wait_for()
        return page.locator("#content .hero").inner_text() if view == "Overview" else page.locator("#content").inner_text()

    def step(number, state, *texts, buttons):
        row = page.locator("#content .steps > li").nth(number - 1)
        assert row.locator(".row > .badge").inner_text() == state, row.inner_text()
        for text in texts:
            assert text in row.inner_text(), (text, row.inner_text())
        assert row.get_by_role("button").all_text_contents() == buttons, row.inner_text()

    page.route(matches, answer)
    zsh_missing = shell("zsh", "not_set_up", usual=True)
    unreadable = {"source_path": "fail-closed"}
    first = "Correct the policy file first."

    # An unreadable policy stops commands only where a shell that can block starts Tirith.
    hero = show([zsh_missing], policy=unreadable)
    assert "does not check the commands that you type" in hero and "refuses every command" not in hero, hero
    step(1, "To do", first, buttons=[])
    step(2, "To do", first, buttons=[])
    step(3, "To do", first, buttons=[])
    hero = show([shell("zsh", usual=True)], policy=unreadable)
    assert "so it refuses every command" in hero and "does not check" not in hero, hero
    hero = show([shell("bash", reach="warns_only", usual=True)], policy=unreadable)
    assert "refuses every command" not in hero and "can only warn" in hero, hero

    # An open terminal of another shell does not finish the usual one.
    hero = show([zsh_missing, shell("bash")], terminals=1)
    assert "Tirith is running in 1 open terminal" in hero and "Zsh, your usual shell, does not start Tirith." in hero, hero
    step(1, "To do", "Bash starts Tirith, but Zsh, your usual shell, does not.", buttons=["Set up Zsh"])
    show([shell("zsh", usual=True), shell("bash", "not_set_up", "not_tested")], terminals=1)
    step(1, "Done", "Zsh starts Tirith.", buttons=[])

    # The service knows more about a shell than the page; without a command there is none to copy.
    hero = show([shell("bash", reach="warns_only", usual=True, note="Fixture limit with `code`.")])
    assert "Fixture limit with code." in hero and "can only warn" not in hero, hero
    by_hand = shell("pwsh", "broken", usual=True, command=None, note="Fixture manual step.")
    show([by_hand])
    step(1, "To do", "Fixture manual step.", buttons=[])
    integrations = show([by_hand], view="Integrations")
    assert "Fixture manual step." in integrations, integrations
    terminals = page.locator("#content section").filter(has=page.get_by_role("heading", name="Your terminals", exact=True))
    assert terminals.get_by_role("button").count() == 0

    # Windows PowerShell can refuse the start-up file; the page names the sign and the command.
    windows = {"project": "C:\\shop", "terminals": None}
    allow = "Set-ExecutionPolicy -Scope CurrentUser RemoteSigned"
    assert allow in show([shell("powershell", usual=True)], **windows)
    assert allow in show([shell("powershell", usual=True)], view="Integrations", **windows)
    assert allow not in show([shell("pwsh", usual=True)], **windows)
    elsewhere = show([shell("pwsh", usual=True), shell("powershell")])
    assert "start-up file of PowerShell 7." in elsewhere and "Windows PowerShell" not in elsewhere, elsewhere

    # Without an automatic refresh an old list is still old.
    ready = {"installed": True, "status": "ok", "refresh_interval_hours": 0, "error": None, "counts": None}
    codex = {"tool": "codex", "name": "Codex", "scope": "user", "state": "set_up", "reach": "on_request"}
    show([zsh_missing], freshness={**ready, "age_hours": 49.0}, agents=[codex])
    step(3, "To do", buttons=["Refresh the list"])
    step(4, "Done", "Codex can use Tirith's tools, but Tirith does not check every command that it runs.", buttons=["Open Integrations"])
    show([zsh_missing], freshness={**ready, "age_hours": 47.0})
    step(3, "Done", buttons=[])

    # A refusal is an answer: there is nothing to retry and nothing pending.
    for _ in range(2):
        page.get_by_role("button", name="Set up Zsh", exact=True).click()
        page.get_by_role("heading", name="Tirith did not accept this change", exact=True).wait_for()
        details = page.locator("#operation-content").inner_text()
        assert "fixture refusal" in details and "fixture reason" in details, details
        assert page.locator("#operation-actions button").count() == 0
        page.get_by_role("button", name="Close change details").click()
    page.unroute(matches, answer)
    page.get_by_role("button", name="Refresh", exact=True).click()
    page.locator('#content[aria-busy="false"]').wait_for()


def run(binary, output):
    report = {"schema_version": 1, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "checks": [], "operation_observations": [], "api_observations": [],
              "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "execution_claim": "local_control_workflow_only"}
    with browser_fixture(binary, output, report, "tirith-browser-fixture-", 900) as owner:
        root = owner.root
        names = {"HOME": "home", "USERPROFILE": "home", "XDG_CONFIG_HOME": "home/.config",
                 "XDG_CONFIG_DIRS": "config-dirs", "XDG_DATA_HOME": "data", "XDG_STATE_HOME": "state",
                 "XDG_CACHE_HOME": "cache", "XDG_RUNTIME_DIR": "runtime", "APPDATA": "appdata",
                 "LOCALAPPDATA": "local-appdata", "TMPDIR": "temp", "TMP": "temp", "TEMP": "temp"}
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C"}
        for key, suffix in names.items():
            directory = root / suffix
            directory.mkdir(parents=True, exist_ok=True)
            env[key] = str(directory)
        env.update({"TIRITH_OFFLINE": "1", "TIRITH_THREATDB_PATH": str(root / "missing-db"),
                    "TIRITH_THREATDB_SUPPLEMENTAL_PATH": str(root / "missing-supplemental")})
        managed_root = root / "FIELD_PRIVATE"
        managed_root.mkdir()
        env["TIRITH_POLICY_ROOT"] = str(managed_root)
        project = root / "project"
        (project / ".git").mkdir(parents=True)
        manifest = project / "package.json"
        manifest.write_text(json.dumps({"name":"browser-fixture", "scripts":{"install":"touch never-created"}}))
        config = root / "home/.config/tirith"
        config.mkdir(parents=True)
        policy = config / "policy.yml"
        policy.write_text("custom_operator_note: preserve-browser-fixture\n")
        audit_dir = root / "data/tirith"
        audit_dir.mkdir(parents=True)
        hostile = '<img src=x onerror="window.__tirithInjected=true">'
        audit = audit_dir / "log.jsonl"
        event_id = str(uuid.uuid4())
        prior_checks = "".join(json.dumps({"timestamp": "2026-09-11T00:00:00Z", "action": "Block",
                                            "command_redacted": f"history-check-{index}"}) + "\n" for index in range(600))
        audit.write_text(prior_checks + json.dumps({"timestamp": "2026-09-12T00:00:00Z", "action": "WarnAck",
                                    "event_id": event_id,
                                    "command_redacted": hostile, "rule_ids": ["curl_pipe_shell"]}) + "\n")
        launch, origin, token, csrf = owner.launch(project, env)
        errors = []
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, timeout=30000)
                page = browser.new_page(viewport={"width": 1440, "height": 1050})
                page.set_default_timeout(30000)
                page.set_default_navigation_timeout(30000)
                page.on("pageerror", lambda error: errors.append(safe_diagnostic(error, owner.authentication)))
                observed_started = time.monotonic()
                def observe_response(response):
                    path = urllib.parse.urlsplit(response.url).path
                    if path not in ("/api/plans", "/api/operations") or len(report["api_observations"]) >= 512:
                        return
                    try:
                        body = response.json()
                        sent = response.request.post_data_json or {}
                        operation = body.get("operation") or body
                        report["api_observations"].append({"elapsed_seconds":time.monotonic() - observed_started,
                            "path":path, "status":response.status, "action":sent.get("action"),
                            "operation_id":sent.get("operation_id"), "state":operation.get("state"),
                            "active_action":operation.get("active_action"), "error_present":bool(body.get("error"))})
                    except Exception as error:
                        report["api_observations"].append({"path":path, "observation_error":type(error).__name__})
                page.on("response", observe_response)
                try:
                    page.goto(launch["url"])
                    page.wait_for_load_state("networkidle")
                    page.get_by_role("heading", name="Overview", exact=True).wait_for()
                    page.locator('#content[aria-busy="false"]').wait_for()
                    assert "token=" not in page.url and "code=" not in page.url
                    page.get_by_role("heading", name="Tirith is not set up in your terminal yet", exact=True).wait_for()
                    page.get_by_role("heading", name="Get started", exact=True).wait_for()
                    steps = page.locator("#content .steps > li")
                    assert steps.count() == 4
                    for index in range(4):
                        state = steps.nth(index).locator(".row > .badge").inner_text()
                        assert state in ("Done", "To do"), state
                        assert steps.nth(index).get_by_role("button").count() == 1 or state == "Done"
                    assert "protected" not in page.locator("#content").inner_text().lower()
                    page.screenshot(path=str(output / "overview-wide.png"), full_page=True)
                    report["checks"].append("overview_uses_evidence_not_assumed_blocking")
                    check_page_states(page)
                    report["checks"].append("overview_and_integrations_claim_only_what_the_answers_say")
                    page.get_by_label("Project-relative files (optional)", exact=True).fill("package.json")
                    page.get_by_role("button", name="Inspect selected project files", exact=True).click()
                    page.get_by_role("button", name="Recheck retained file identities", exact=True).wait_for()
                    assert not (project / "never-created").exists()
                    assert not (project / "node_modules").exists()
                    replacement = project / "replacement.json"
                    replacement.write_bytes(manifest.read_bytes())
                    replacement.replace(manifest)
                    page.get_by_role("button", name="Recheck retained file identities", exact=True).click()
                    page.get_by_text("1 identities changed since capture.", exact=False).wait_for()
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("explicit_project_review_is_inert_and_detects_identical_replacement")
                    fixture = Path(__file__).resolve().parents[1] / "crates/tirith-core/tests/fixtures/npm/npm-11.19.0-portable-pax.tgz"
                    (project / "package.tgz").write_bytes(fixture.read_bytes())
                    (project / "previous.tgz").write_bytes(fixture.read_bytes())
                    page.get_by_label("npm tarball in this project", exact=True).fill("package.tgz")
                    page.get_by_role("button", name="Inspect npm tarball", exact=True).click()
                    page.get_by_role("heading", name="npm artifact inspection", exact=True).wait_for()
                    page.get_by_role("button", name="Refresh and download npm report", exact=True).wait_for()
                    assert "769755af559bda513cfe86d6c433bf8e6c0b2431dbb24955393e0dc69eeb2c0f" in page.locator("#operation-content").inner_text()
                    assert not (project / "node_modules").exists()
                    page.get_by_role("button", name="Close change details").click()
                    page.get_by_label("Previous npm tarball (for comparison)", exact=True).fill("previous.tgz")
                    page.get_by_role("button", name="Compare npm tarballs", exact=True).click()
                    page.get_by_role("heading", name="npm release comparison", exact=True).wait_for()
                    page.get_by_text("0 observed changes", exact=False).wait_for()
                    assert not (project / "package-lock.json").exists()
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("npm_artifact_inspection_and_comparison_bind_hashes_without_installation")
                    for name in ["Activity", "Protection", "Exceptions", "Integrations", "Settings"]:
                        page.get_by_role("button", name=name, exact=True).click()
                        page.get_by_role("heading", name=name, exact=True).wait_for()
                        page.locator('#content[aria-busy="false"]').wait_for()
                        assert not page.get_by_text("This view could not be refreshed.", exact=False).count()
                    report["checks"].append("all_six_pages_load_real_service_models")
                    page.get_by_role("button", name="Activity", exact=True).click()
                    page.locator("#content .row code").filter(has_text=hostile).first.wait_for()
                    assert page.evaluate("window.__tirithInjected === undefined")
                    assert page.locator("#content img").count() == 0
                    report["checks"].append("hostile_history_is_text_not_markup")
                    activity_rows = page.locator("#content .row code")
                    assert activity_rows.first.inner_text() == hostile
                    assert activity_rows.nth(1).inner_text() == "history-check-599"
                    assert activity_rows.count() == 100
                    page.get_by_role("button", name="Show older entries", exact=True).click()
                    page.get_by_text("history-check-401", exact=True).wait_for()
                    assert activity_rows.count() == 200
                    assert activity_rows.first.inner_text() == hostile
                    assert activity_rows.nth(100).inner_text() == "history-check-500"
                    page.get_by_role("button", name="Refresh recent activity", exact=True).click()
                    page.get_by_text("Showing 100 checks in 100 entries", exact=False).wait_for()
                    assert activity_rows.count() == 100
                    report["checks"].append("activity_opens_newest_pages_older_and_refreshes_without_reordering")
                    page.get_by_role("button", name="Record expectation", exact=True).click()
                    page.get_by_role("button", name="Review expectation label", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    feedback = root / "state/tirith/feedback" / (event_id + ".json")
                    annotation = json.loads(feedback.read_text())
                    assert annotation["expectation"] == "expected" and annotation["policy_changed"] is False
                    assert hostile not in feedback.read_text()
                    annotated = request(origin, token, csrf, "/api/history", {"limit":100})
                    assert any(entry.get("expectation") == "expected" and entry["event_id"] == event_id for entry in annotated["annotations"]["entries"])
                    page.get_by_role("button", name="Undo owned change", exact=True).click()
                    page.locator("#operation-content .badge").filter(has_text="undone").wait_for(timeout=40000)
                    assert not feedback.exists() or not feedback.read_text()
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("incident_annotation_is_reviewed_metadata_and_undoable")
                    page.get_by_role("button", name="Protection", exact=True).click()
                    page.get_by_role("button", name="Review recent warnings", exact=True).click()
                    page.get_by_role("heading", name="Recent warnings", exact=True).wait_for()
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("bounded_tuning_review_loads_without_mutating_policy")
                    large_org_policy = managed_root / ".tirith/policy.yaml"
                    large_org_policy.parent.mkdir(exist_ok=True)
                    approvals = [{"rule_ids":["credential_in_command"], "timeout_secs":30,
                                  "fallback":"block"}] * 3600
                    try:
                        large_org_policy.write_text("approval_rules: " + json.dumps(approvals) + "\n")
                        large_policy = request(origin, token, csrf, "/api/policy")
                        assert len(large_policy["policy"]["approval_rules"]) == 3600
                        compound = large_policy["personal_controls"]["approval_rules"]
                        assert compound["effective_value_omitted"] is True and compound["effective_value"] is None
                        page.get_by_role("button", name="Protection", exact=True).click()
                        page.locator('#content[aria-busy="false"]').wait_for()
                        assert not page.get_by_text("This view could not be refreshed.", exact=False).count()
                        page.get_by_role("button", name="Compare and review").nth(1).click()
                        page.get_by_text("Value too large to display here", exact=True).wait_for()
                        page.get_by_role("button", name="Close change details").click()
                        large_org_policy.write_text("approval_rules: " + json.dumps(approvals[:1] * 5500) + "\n")
                        large_policy = request(origin, token, csrf, "/api/policy")
                        assert len(large_policy["policy"]["approval_rules"]) == 5500
                        assert large_policy["personal_controls_omitted"] is True
                        assert "personal_controls" not in large_policy
                        page.get_by_role("button", name="Protection", exact=True).click()
                        page.locator('#content[aria-busy="false"]').wait_for()
                        page.get_by_text("Field summaries are unavailable because this policy response is large.", exact=False).wait_for()
                        assert page.get_by_label("Personal value", exact=True).is_disabled()
                        assert page.get_by_role("button", name="Compare personal change", exact=True).is_disabled()
                    finally:
                        large_org_policy.unlink()
                    report["checks"].append("large_approval_policy_retains_full_details_with_explicit_bounded_field_summary")
                    page.get_by_role("button", name="Protection", exact=True).click()
                    page.locator('#content[aria-busy="false"]').wait_for()
                    page.get_by_role("button", name="Compare and review").nth(1).click()
                    page.get_by_role("columnheader", name="Effective now and source", exact=True).wait_for()
                    assert page.locator("#operation-content .policy-field-control").count() > 0
                    assert "Tirith reads the values in effect again after the change." in page.locator("#operation-content").inner_text()
                    page.get_by_role("button", name="Create change plan", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).wait_for()
                    assert "protection_profile" not in policy.read_text()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    assert "balanced" in policy.read_text()
                    assert not (config / "policy.yaml").exists()
                    assert "preserve-browser-fixture" in policy.read_text()
                    page.get_by_text("Tirith read these values again after the change.", exact=False).wait_for()
                    page.get_by_role("heading", name="approval_rules", exact=True).wait_for()
                    page.screenshot(path=str(output / "profile-completed.png"), full_page=True)
                    page.get_by_role("button", name="Undo owned change", exact=True).click()
                    page.locator("#operation-content .badge").filter(has_text="undone").wait_for(timeout=40000)
                    assert "protection_profile" not in policy.read_text()
                    page.get_by_text("Tirith read these values again after the change.", exact=False).wait_for()
                    report["checks"].append("profile_preview_apply_readback_undo_preserves_yml")
                    page.get_by_role("button", name="Close change details").click()
                    # Three buttons have this name, so the focus goes to the title and not to another profile.
                    page.locator('#content[aria-busy="false"]').wait_for()
                    assert page.evaluate("document.activeElement.id") == "title"
                    page.get_by_role("button", name="Protection", exact=True).click()
                    page.locator('#content[aria-busy="false"]').wait_for()
                    page.get_by_label("Setting", exact=True).select_option("strict_warn")
                    assert page.get_by_label("Personal value", exact=True).is_enabled()
                    page.get_by_label("Personal value", exact=True).select_option("true")
                    page.get_by_role("button", name="Compare personal change", exact=True).click()
                    page.get_by_role("heading", name="Review personal setting", exact=True).wait_for()
                    page.get_by_role("button", name="Create change plan", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    page.get_by_text("Tirith read these values again after the change.", exact=False).wait_for()
                    readback = page.locator("#operation-content section").filter(has=page.get_by_role("heading", name="Values in effect now", exact=True))
                    assert readback.get_by_role("heading", name="strict_warn", exact=True).count() == 1
                    assert readback.get_by_text("On", exact=True).count() == 1
                    page.get_by_role("button", name="Undo owned change", exact=True).click()
                    page.locator("#operation-content > .badge").filter(has_text="undone").wait_for(timeout=40000)
                    page.get_by_text("Tirith read these values again after the change.", exact=False).wait_for()
                    assert readback.get_by_text("Off", exact=True).count() == 1
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("personal_setting_preview_apply_and_undo_show_fresh_effective_values")

                    # The new settings keep their JSON type: hours are a number.
                    page.locator('#content[aria-busy="false"]').wait_for()
                    page.get_by_label("Setting", exact=True).select_option("auto_update_hours")
                    page.get_by_label("Personal value", exact=True).select_option("72")
                    with page.expect_request(lambda sent: urllib.parse.urlsplit(sent.url).path == "/api/settings/preview") as hours:
                        page.get_by_role("button", name="Compare personal change", exact=True).click()
                    assert hours.value.post_data_json == {"setting":"auto_update_hours", "value":72}
                    page.get_by_role("heading", name="Review personal setting", exact=True).wait_for()
                    page.get_by_role("button", name="Close change details").click()
                    lookups = page.locator("#content section").filter(has=page.get_by_role("heading", name="Package lookups", exact=True))
                    lookups.get_by_role("button", name="Turn off the OSV lookup", exact=True).click()
                    page.get_by_role("heading", name="Review package lookups", exact=True).wait_for()
                    page.get_by_role("button", name="Close change details").click()
                    assert "threat_intel" not in policy.read_text()
                    report["checks"].append("lookup_and_refresh_settings_are_previewed_with_their_json_type")

                    # The switch that refuses every agent-skill install is off
                    # until a person turns it on, here or in onboarding.
                    page.get_by_role("button", name="Protection", exact=True).click()
                    page.locator('#content[aria-busy="false"]').wait_for()
                    skills = page.locator("#content section").filter(has=page.get_by_role("heading", name="Agent skill installs", exact=True))
                    assert skills.get_by_text("Checked before install", exact=True).count() == 1
                    assert "block_skill_installs" not in policy.read_text()
                    skills.get_by_role("button", name="Block every skill install", exact=True).click()
                    page.get_by_role("heading", name="Review skill installs", exact=True).wait_for()
                    page.get_by_role("button", name="Create change plan", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    assert "block_skill_installs: true" in policy.read_text()
                    page.get_by_role("button", name="Close change details").click()
                    page.get_by_role("button", name="Protection", exact=True).click()
                    page.locator('#content[aria-busy="false"]').wait_for()
                    assert skills.get_by_text("Every install blocked", exact=True).count() == 1
                    page.screenshot(path=str(output / "skill-installs-blocked.png"), full_page=True)
                    skills.get_by_role("button", name="Allow checked skill installs", exact=True).click()
                    page.get_by_role("heading", name="Review skill installs", exact=True).wait_for()
                    page.get_by_role("button", name="Create change plan", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    assert "block_skill_installs: false" in policy.read_text()
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("skill_install_switch_is_off_by_default_and_toggles")

                    # Real resolver fixtures: repository tightening is a
                    # constraint, while a selected organization replaces the
                    # personal authority even for an omitted scalar field.
                    repo_policy = project / ".tirith/policy.yaml"
                    repo_policy.parent.mkdir(exist_ok=True)
                    repo_policy.write_text("strict_warn: true\n")
                    page.get_by_role("button", name="Protection", exact=True).click()
                    page.locator('#content[aria-busy="false"]').wait_for()
                    assert page.get_by_label("Personal value", exact=True).is_enabled()
                    assert "Repository policy" in page.locator("#content .policy-field-control").inner_text()
                    repo_policy.unlink()
                    org_policy = managed_root / ".tirith/policy.yaml"
                    org_policy.parent.mkdir(exist_ok=True)
                    org_policy.write_text("paranoia: 2\ndlp_custom_patterns: [FIELD_PRIVATE]\n")
                    page.get_by_role("button", name="Protection", exact=True).click()
                    page.locator('#content[aria-busy="false"]').wait_for()
                    assert page.get_by_label("Personal value", exact=True).is_disabled()
                    assert page.get_by_role("button", name="Compare personal change", exact=True).is_disabled()
                    control_text = page.locator("#content .policy-field-control").inner_text()
                    assert "Built-in defaults" in control_text and "Managed by Organization policy" in control_text
                    assert "FIELD_PRIVATE" not in control_text
                    page.get_by_label("Setting", exact=True).select_option("rule_severity")
                    page.get_by_label("Rule to customize", exact=True).fill("curl_pipe_shell")
                    assert page.get_by_label("Personal value", exact=True).is_disabled()
                    assert "Not set" in page.locator("#content .policy-field-control").inner_text()
                    page.get_by_role("button", name="Compare and review", exact=True).nth(2).click()
                    page.get_by_role("heading", name="Review personal profile", exact=True).wait_for()
                    assert page.get_by_role("button", name="Create change plan", exact=True).is_disabled()
                    assert "FIELD_PRIVATE" not in page.locator("#operation-content").inner_text()
                    page.screenshot(path=str(output / "managed-profile-wide.png"), full_page=True)
                    page.set_viewport_size({"width":390, "height":844})
                    page.screenshot(path=str(output / "managed-profile-narrow.png"), full_page=True)
                    dimensions = page.evaluate("({width:innerWidth, document:document.documentElement.scrollWidth})")
                    assert dimensions["document"] <= dimensions["width"], f"managed profile overflows narrow viewport: {dimensions}"
                    page.set_viewport_size({"width":1440, "height":1050})
                    page.get_by_role("button", name="Close change details").click()
                    org_policy.unlink()
                    report["checks"].append("field_authority_distinguishes_repository_constraints_and_redacted_managed_locks")
                    page.get_by_role("button", name="Exceptions", exact=True).click()
                    page.get_by_label("Exact target", exact=True).fill("https://fixture.example/install.sh")
                    page.get_by_label("Rule ID", exact=True).fill("curl_pipe_shell")
                    page.get_by_label("Reason", exact=True).fill("browser fixture")
                    page.get_by_role("button", name="Review exception", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    page.get_by_role("button", name="Close change details").click()
                    page.get_by_role("button", name="Refresh", exact=True).click()
                    page.get_by_text("https://fixture.example/install.sh", exact=True).wait_for()
                    page.get_by_role("button", name="Explain trust eligibility", exact=True).click()
                    page.get_by_text("Inspect complete details", exact=True).click()
                    page.get_by_text('"command_evaluated": false', exact=False).wait_for()
                    page.get_by_role("button", name="Close change details").click()
                    page.get_by_role("button", name="Revoke", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    report["checks"].append("project_exception_apply_explain_revoke")
                    page.get_by_role("button", name="Close change details").click()
                    page.get_by_role("button", name="Settings", exact=True).click()
                    page.get_by_role("heading", name="Saved changes and recovery", exact=True).wait_for()
                    page.get_by_role("button", name="Open saved operation", exact=True).first.click()
                    page.get_by_role("button", name="Refresh stored status", exact=True).wait_for()
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("saved_operation_can_be_reopened_without_replaying")
                    page.get_by_label("Incident event IDs", exact=True).fill(event_id)
                    page.get_by_role("button", name="Preview support report", exact=True).click()
                    page.get_by_role("button", name="Download with fresh redaction", exact=True).wait_for()
                    with page.expect_download() as download_info:
                        page.get_by_role("button", name="Download with fresh redaction", exact=True).click()
                    support = json.loads(Path(download_info.value.path()).read_text())
                    assert support["shared"] is False and support["incidents"][0]["id"] == event_id
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("selected_support_report_previews_and_downloads_without_upload")
                    # The hostile history row above is deliberately a legacy
                    # display fixture. Add an actual writer-produced chain tail
                    # before requesting a verified rotation checkpoint.
                    owner.cli(project, env, "hook-event", "--integration", "browser-fixture",
                              "--hook-type", "retention", "--event", "before")
                    original_audit = audit.read_bytes()
                    page.get_by_role("button", name="Review audit rotation", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).wait_for()
                    assert audit.read_bytes() == original_audit
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    assert audit.read_bytes() != original_audit
                    page.get_by_role("button", name="Undo owned change", exact=True).click()
                    page.locator("#operation-content .badge").filter(has_text="undone").wait_for(timeout=40000)
                    assert audit.read_bytes() == original_audit
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("reviewed_audit_rotation_preserves_and_restores_exact_history")
                    page.get_by_role("button", name="Review audit rotation", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).wait_for()
                    page.get_by_text("Stored operation and recovery details", exact=True).click()
                    segment_id = json.loads(page.locator("#operation-content details pre").last.inner_text())["operation_id"]
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    active_after_rotation = audit.read_bytes()
                    page.get_by_role("button", name="Close change details").click()
                    page.get_by_label("Retained segment ID", exact=True).fill(segment_id)
                    page.get_by_role("button", name="Review segment export", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).wait_for()
                    page.get_by_text("Stored operation and recovery details", exact=True).click()
                    export_id = json.loads(page.locator("#operation-content details pre").last.inner_text())["operation_id"]
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    exported = audit_dir / "audit-exports" / export_id
                    assert (exported / "manifest.json").exists()
                    assert audit.read_bytes() == active_after_rotation
                    page.get_by_role("button", name="Close change details").click()
                    page.get_by_label("I understand that deleting this segment permanently removes its retained records", exact=True).check()
                    page.get_by_role("button", name="Review permanent segment deletion", exact=True).click()
                    page.get_by_text("This operation permanently deletes retained records.", exact=False).wait_for()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.locator("#operation-content .badge").filter(has_text="completed").wait_for(timeout=40000)
                    assert page.get_by_role("button", name="Undo owned change", exact=True).count() == 0
                    assert not (audit_dir / "audit-segments" / segment_id / "manifest.json").exists()
                    assert (exported / "manifest.json").exists()
                    assert audit.read_bytes() == active_after_rotation
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("segment_export_and_acknowledged_deletion_preserve_active_log_without_false_undo")
                    page.get_by_role("button", name="Protection", exact=True).click()
                    page.get_by_label("Representative commands, one per line", exact=True).fill("echo review-only\ncurl https://example.org/install.sh | sh")
                    page.get_by_role("button", name="Prepare impact review", exact=True).click()
                    page.get_by_text("Personal profile impact:", exact=False).wait_for()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    page.get_by_text("Personal profile impact:", exact=False).wait_for()
                    assert "balanced" in policy.read_text()
                    page.get_by_role("button", name="Undo owned change", exact=True).click()
                    page.locator("#operation-content .badge").filter(has_text="undone").wait_for(timeout=40000)
                    assert "protection_profile" not in policy.read_text()
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("impact_review_survives_status_apply_and_undo")
                    page.get_by_role("button", name="Integrations", exact=True).click()
                    # Native select option text participates in Playwright's
                    # wrapping-label lookup; select by its unique label prefix.
                    page.get_by_label("Intended shell", exact=False).select_option("bash")
                    page.get_by_role("button", name="Review setup", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).wait_for()
                    assert not list((root / "home").glob(".bash*"))
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    profiles = list((root / "home").glob(".bash*"))
                    assert profiles and any("BEGIN tirith-hook" in path.read_text() for path in profiles)
                    page.get_by_role("button", name="Undo owned change", exact=True).click()
                    page.locator("#operation-content .badge").filter(has_text="undone").wait_for(timeout=40000)
                    assert all("BEGIN tirith-hook" not in path.read_text() for path in profiles if path.exists())
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("shell_setup_plan_apply_undo_uses_owned_startup_blocks")
                    # A finished change renders the page again.
                    page.locator('#content[aria-busy="false"]').wait_for()
                    for panel_name in ("Your terminals", "Coding agents"):
                        page.get_by_role("heading", name=panel_name, exact=True).wait_for()
                    page.get_by_label("Personal setup shell", exact=True).select_option("bash")
                    selected_agent = page.get_by_label("Include Claude Code", exact=True)
                    assert not selected_agent.is_checked(), "agent configuration requires explicit selection"
                    # Combined Claude setup has no host-version or platform pin:
                    # it needs only a trusted python3 (the fixture PATH has the
                    # system one) and writes the explicit personal hook command.
                    # Configuration only; this proves no running agent is protected.
                    assert shutil.which("python3", path=env["PATH"]), "fixture needs a system python3"
                    before_agent_policy = policy.read_bytes()
                    assert not (root / "home/.claude").exists()
                    selected_agent.check()
                    with page.expect_response(lambda response: urllib.parse.urlsplit(response.url).path == "/api/plans") as agent_plan:
                        page.get_by_role("button", name="Review personal setup", exact=True).click()
                    agent_response = agent_plan.value
                    agent_request = agent_response.request.post_data_json
                    assert agent_request["kind"] == "recommended_setup"
                    assert agent_request["change"] == {"shell":"bash", "profile":"balanced", "claude_code":True}
                    assert str(uuid.UUID(agent_request["operation_id"])) == agent_request["operation_id"]
                    assert agent_response.status == 200, agent_response.text()
                    agent_preview = agent_response.json()["preview"]["agent"]
                    assert agent_preview["kind"] == "claude_setup_preview" and agent_preview["applied"] is False, agent_preview
                    assert "host_version" not in agent_preview and agent_preview["verified_blocking"] is False
                    assert not (root / "home/.claude").exists(), "review must not write Claude configuration"
                    agent_started = time.monotonic()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=120000)
                    report["operation_observations"].append({"kind":"combined_personal_setup_with_claude_apply",
                        "elapsed_seconds":time.monotonic() - agent_started, "fixture_deadline_seconds":120})
                    claude_settings = json.loads((root / "home/.claude/settings.json").read_text())
                    claude_command = claude_settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
                    assert claude_command.endswith(' "$HOME/.claude/hooks/tirith-check.py" || exit 2'), claude_command
                    assert (root / "home/.claude/hooks/tirith-check.py").is_file()
                    page.get_by_role("button", name="Undo owned change", exact=True).click()
                    page.locator("#operation-content .badge").filter(has_text="undone").wait_for(timeout=120000)
                    assert json.loads((root / "home/.claude/settings.json").read_text()) == {}
                    assert policy.read_bytes() == before_agent_policy
                    assert all("BEGIN tirith-hook" not in path.read_text() for path in (root / "home").glob(".bash*"))
                    report["checks"].append("explicit_claude_selection_plans_applies_and_undoes_the_personal_claude_hook")
                    page.get_by_role("button", name="Close change details").click()
                    page.locator('#content[aria-busy="false"]').wait_for()
                    page.get_by_label("Personal setup shell", exact=True).select_option("bash")
                    selected_agent.uncheck()
                    with page.expect_response(lambda response: urllib.parse.urlsplit(response.url).path == "/api/plans") as shell_only_plan:
                        page.get_by_role("button", name="Review personal setup", exact=True).click()
                    assert shell_only_plan.value.status == 200
                    assert shell_only_plan.value.request.post_data_json["change"]["claude_code"] is False
                    combined_started = time.monotonic()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    # The first three-step debug run was still making recorded
                    # progress at the old 40s fixture deadline. Preserve the
                    # observed duration; this deadline is not a product SLO.
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=120000)
                    report["operation_observations"].append({"kind":"combined_personal_setup_apply",
                        "elapsed_seconds":time.monotonic() - combined_started, "fixture_deadline_seconds":120})
                    assert "balanced" in policy.read_text() and "preserve-browser-fixture" in policy.read_text()
                    assert any("BEGIN tirith-hook" in path.read_text() for path in (root / "home").glob(".bash*"))
                    combined_undo_started = time.monotonic()
                    page.get_by_role("button", name="Undo owned change", exact=True).click()
                    page.locator("#operation-content .badge").filter(has_text="undone").wait_for(timeout=120000)
                    report["operation_observations"].append({"kind":"combined_personal_setup_undo",
                        "elapsed_seconds":time.monotonic() - combined_undo_started, "fixture_deadline_seconds":120})
                    assert "protection_profile" not in policy.read_text()
                    assert all("BEGIN tirith-hook" not in path.read_text() for path in (root / "home").glob(".bash*"))
                    page.get_by_role("button", name="Close change details").click()
                    report["checks"].append("combined_personal_setup_applies_and_undoes_profile_and_hook_together")
                    page.set_viewport_size({"width": 390, "height": 844})
                    page.get_by_role("button", name="Overview", exact=True).click()
                    page.locator('#content[aria-busy="false"]').wait_for()
                    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                    page.screenshot(path=str(output / "overview-narrow.png"), full_page=True)
                    report["checks"].append("narrow_layout_has_no_horizontal_overflow")
                    assert not errors, errors
                except Exception as error:
                    report.update(passed=False, error=safe_diagnostic(error, owner.authentication), browser_errors=errors)
                    (output / "browser-results.json").write_text(json.dumps(report, indent=2) + "\n")
                    page.screenshot(path=str(output / "failure.png"), full_page=True)
                    (output / "failure-view.txt").write_text(page.locator("body").inner_text())
                    (output / "failure-details.json").write_text(json.dumps(page.locator("#operation-content pre").all_text_contents(), indent=2))
                    raise
                finally:
                    browser.close()
        finally:
            report["browser_errors"] = errors
        report["binary_unchanged_during_run"] = report["binary_sha256"] == hashlib.sha256(binary.read_bytes()).hexdigest()
        assert report["binary_unchanged_during_run"], "candidate binary changed during browser run"
    print(json.dumps({"passed": report["passed"], "checks": report["checks"], "binary_sha256": report["binary_sha256"]}))


def run_response_order(binary, output, app_js=None):
    """Delay real API responses; all plans, mutations and refresh refusals are real."""
    source = app_js.read_bytes() if app_js else None
    report = {"schema_version": 1, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "source_override": source is not None,
              "app_js_sha256": hashlib.sha256(source).hexdigest() if source else None,
              "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "execution_claim": "real_backend_response_order_with_source_override" if source else "embedded_candidate_response_order",
              "checks": [], "requests": [], "delayed_responses": []}
    with browser_fixture(binary, output, report, "tirith-browser-order-", 360) as owner:
        root = owner.root
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C"}
        for key, suffix in {"HOME":"home", "USERPROFILE":"home", "XDG_CONFIG_HOME":"home/.config",
                            "XDG_CONFIG_DIRS":"config-dirs", "XDG_DATA_HOME":"data", "XDG_STATE_HOME":"state",
                            "XDG_CACHE_HOME":"cache", "XDG_RUNTIME_DIR":"runtime", "APPDATA":"appdata",
                            "LOCALAPPDATA":"local-appdata", "TMPDIR":"temp", "TMP":"temp", "TEMP":"temp"}.items():
            path = root / suffix
            path.mkdir(parents=True, exist_ok=True)
            env[key] = str(path)
        env.update({"TIRITH_OFFLINE":"1", "TIRITH_THREATDB_PATH":str(root / "missing-db"),
                    "TIRITH_THREATDB_SUPPLEMENTAL_PATH":str(root / "missing-supplemental")})
        project = root / "project"
        (project / ".git").mkdir(parents=True)
        policy = root / "home/.config/tirith/policy.yml"
        policy.parent.mkdir()
        policy.write_text("custom_operator_note: preserve-response-order-fixture\n")
        launch, origin, token, csrf = owner.launch(project, env)
        errors, rules, held = [], [], []
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True, timeout=30000)
                page = browser.new_page(viewport={"width":1440, "height":1050})
                page.set_default_timeout(30000)
                page.set_default_navigation_timeout(30000)
                page.on("pageerror", lambda error: errors.append(safe_diagnostic(error, owner.authentication)))
                if source is not None:
                    page.route(origin + "/app.js", lambda route: route.fulfill(status=200, content_type="text/javascript", body=source))

                def route_api(route):
                    path = urllib.parse.urlsplit(route.request.url).path
                    body = route.request.post_data_json or {}
                    report["requests"].append({"path":path, **body})
                    for rule in list(rules):
                        if path == rule["path"] and all(body.get(key) == value for key, value in rule.get("match", {}).items()):
                            rules.remove(rule)
                            response = route.fetch(timeout=40000)
                            result = response.json()
                            operation = result.get("operation") or result
                            report["delayed_responses"].append({"label":rule["label"], "operation_id":operation.get("operation_id"),
                                "state":operation.get("state"), "phase":operation.get("phase"), "action":body.get("action"), "http_status":response.status})
                            held.append({"rule":rule, "route":route, "response":response, "body":result})
                            if rule.get("abort"):
                                route.abort("failed")
                            return
                    route.continue_()

                page.route(origin + "/api/**", route_api)

                def wait_until(predicate, timeout=20):
                    deadline = time.monotonic() + timeout
                    while not predicate():
                        assert time.monotonic() < deadline, "bounded browser condition timed out"
                        page.wait_for_timeout(25)

                def delay(label, path, match=None, abort=False):
                    rules.append({"label":label, "path":path, "match":match or {}, "abort":abort})

                def delayed(label):
                    wait_until(lambda: any(item["rule"]["label"] == label for item in held))
                    return next(item for item in held if item["rule"]["label"] == label)

                def release(label):
                    item = delayed(label)
                    item["route"].fulfill(response=item["response"])
                    page.wait_for_timeout(100)
                    return item["body"]

                def navigate(name):
                    page.get_by_role("button", name=name, exact=True).click()
                    page.locator('#content[aria-busy="false"]').wait_for()

                def close():
                    page.get_by_role("button", name="Close change details", exact=True).click()
                    page.wait_for_function("!document.querySelector('#operation-dialog').open")

                def stored():
                    # Operation details remain raw canonical IDs/status, even
                    # when the disclosure widget is collapsed.
                    for text in page.locator("#operation-content details pre").all_text_contents():
                        value = json.loads(text)
                        if "operation_id" in value and "state" in value:
                            return value
                    raise AssertionError("no stored operation in the current dialog")

                def profile(name):
                    navigate("Protection")
                    index = {"comfortable":0, "balanced":1, "strict":2}[name]
                    page.get_by_role("button", name="Compare and review", exact=True).nth(index).click()
                    page.get_by_role("button", name="Create change plan", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).wait_for()
                    return stored()["operation_id"]

                def terminal(operation_id, allowed=("completed",)):
                    latest = None
                    def finished():
                        nonlocal latest
                        latest = request(origin, token, csrf, "/api/operations", {"operation_id":operation_id, "action":"status"})
                        return latest["state"] in allowed
                    wait_until(finished, timeout=30)
                    return latest

                def undo():
                    page.get_by_role("button", name="Undo owned change", exact=True).wait_for(timeout=40000)
                    page.get_by_role("button", name="Undo owned change", exact=True).click()
                    page.locator("#operation-content > .badge").filter(has_text="undone").wait_for(timeout=40000)
                    close()

                try:
                    page.goto(launch["url"])
                    page.locator('#content[aria-busy="false"]').wait_for()
                    assert "token=" not in page.url and "code=" not in page.url
                    first_id = profile("balanced")
                    delay("old-planned-status", "/api/operations", {"operation_id":first_id, "action":"status"})
                    page.get_by_role("button", name="Refresh stored status", exact=True).click()
                    assert delayed("old-planned-status")["body"]["state"] == "planned"
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    wait_until(lambda: stored()["state"] != "planned")
                    page.evaluate("""() => { window.__orderStates = []; window.__orderObserver = new MutationObserver(() => {
                        window.__orderStates.push(document.querySelector('#operation-content > .badge')?.textContent);
                    }); window.__orderObserver.observe(document.querySelector('#operation-content'), {childList:true, subtree:true}); }""")
                    release("old-planned-status")
                    assert "planned" not in page.evaluate("window.__orderStates"), "late status regressed admitted work to planned"
                    assert stored()["operation_id"] == first_id and stored()["state"] != "planned"
                    page.evaluate("window.__orderObserver.disconnect()")
                    undo()
                    report["checks"].append("older_same_id_planned_status_cannot_replace_apply_result")

                    readback_id = profile("balanced")
                    delay("old-effective-readback", "/api/policy")
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    delayed("old-effective-readback")
                    page.get_by_role("button", name="Undo owned change", exact=True).click()
                    page.locator("#operation-content > .badge").filter(has_text="undone").wait_for(timeout=40000)
                    page.get_by_text("Tirith read these values again after the change.", exact=False).wait_for()
                    assert stored()["operation_id"] == readback_id
                    current_readback = page.locator("#operation-content").inner_text()
                    current_notice = page.locator("#notice").inner_text()
                    release("old-effective-readback")
                    assert page.locator("#operation-content").inner_text() == current_readback
                    assert page.locator("#notice").inner_text() == current_notice
                    close()
                    report["checks"].append("late_apply_readback_cannot_replace_fresh_undo_policy_or_diagnostics")

                    navigate("Protection")
                    page.get_by_label("Representative commands, one per line", exact=True).fill("echo reviewed-only")
                    delay("coalesced-impact", "/api/plans", {"kind":"policy_rollout"})
                    # Two actual submit events, before either network response;
                    # the application must issue one immutable request/UUID.
                    page.get_by_role("button", name="Prepare impact review", exact=True).evaluate("button => { button.form.requestSubmit(); button.form.requestSubmit(); }")
                    impact = delayed("coalesced-impact")["body"]["operation"]
                    page.wait_for_timeout(150)
                    impact_requests = [item for item in report["requests"] if item["path"] == "/api/plans" and item.get("kind") == "policy_rollout"]
                    assert len(impact_requests) == 1, "duplicate prepare submitted multiple network requests"
                    release("coalesced-impact")
                    page.get_by_role("button", name="Apply reviewed change", exact=True).wait_for()
                    assert stored()["operation_id"] == impact["operation_id"]
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    undo()
                    report["checks"].append("duplicate_prepare_coalesces_one_real_plan_and_preserves_impact_apply_undo")

                    old_id = profile("comfortable")
                    delay("old-apply", "/api/operations", {"operation_id":old_id, "action":"apply"})
                    page.get_by_role("button", name="Apply reviewed change", exact=True).click()
                    delayed("old-apply")
                    terminal(old_id)
                    close()
                    new_id = profile("strict")
                    release("old-apply")
                    assert stored()["operation_id"] == new_id and stored()["state"] == "planned"
                    page.get_by_role("button", name="Request cancellation", exact=True).click()
                    page.locator("#operation-content > .badge").filter(has_text="cancelled").wait_for(timeout=40000)
                    assert terminal(new_id, ("cancelled",))["operation_id"] == new_id
                    assert terminal(old_id)["state"] == "completed"
                    close()
                    report["checks"].append("late_apply_response_cannot_replace_or_redirect_a_new_settings_operation")

                    navigate("Settings")
                    # Updates are terminal commands; the view offers copyable
                    # commands and no browser update or rollback.
                    page.get_by_text("tirith threat-db update", exact=True).wait_for()
                    assert page.get_by_role("button", name="Copy command").count() >= 2
                    for removed in ("Check and review update", "Review saved rollback", "Check and review database refresh"):
                        assert not page.get_by_role("button", name=removed, exact=True).count(), removed
                    # Redirected isolated ThreatDB paths make the guarded refresh
                    # refuse before network access. Hold that real response
                    # while a settings plan is opened; the late refusal must
                    # not take over the new dialog.
                    delay("late-threatdb-refresh", "/api/threatdb/refresh")
                    page.get_by_role("button", name="Refresh threat DB now", exact=True).click()
                    page.get_by_text("Refreshing the signed threat database", exact=False).wait_for()
                    refused = delayed("late-threatdb-refresh")
                    assert refused["response"].status == 409 and "redirected" in refused["body"]["error"], refused["body"]
                    settings_id = profile("balanced")
                    release("late-threatdb-refresh")
                    assert stored()["operation_id"] == settings_id
                    page.get_by_role("button", name="Request cancellation", exact=True).click()
                    page.locator("#operation-content > .badge").filter(has_text="cancelled").wait_for(timeout=40000)
                    close()
                    refreshes = [item for item in report["requests"] if item["path"] == "/api/threatdb/refresh"]
                    assert len(refreshes) == 1, refreshes
                    assert not any(item["path"].startswith("/api/lifecycle/") for item in report["requests"])
                    navigate("Settings")
                    page.get_by_role("button", name="Refresh threat DB now", exact=True).click()
                    page.get_by_text("Refresh did not complete:", exact=False).wait_for(timeout=40000)
                    assert "redirected" in page.locator("#notice").inner_text()
                    report["checks"].append("settings_shows_commands_and_guarded_threatdb_refresh_cannot_take_over_settings")

                    navigate("Protection")
                    page.get_by_role("button", name="Compare and review", exact=True).nth(2).click()
                    delay("uncertain-plan", "/api/plans", {"kind":"profile"}, abort=True)
                    page.get_by_role("button", name="Create change plan", exact=True).click()
                    page.get_by_role("button", name="Retry the same request", exact=True).wait_for()
                    uncertain = delayed("uncertain-plan")["body"]["operation"]["operation_id"]
                    page.get_by_role("button", name="Retry the same request", exact=True).click()
                    page.get_by_role("button", name="Apply reviewed change", exact=True).wait_for()
                    assert stored()["operation_id"] == uncertain
                    retries = [item for item in report["requests"] if item.get("operation_id") == uncertain and item["path"] == "/api/plans"]
                    assert len(retries) == 2 and retries[0] == retries[1]
                    page.get_by_role("button", name="Request cancellation", exact=True).click()
                    page.locator("#operation-content > .badge").filter(has_text="cancelled").wait_for(timeout=40000)
                    close()
                    report["checks"].append("uncertain_prepare_retries_original_id_and_intent_without_new_plan")
                    assert not errors, errors
                    assert "preserve-response-order-fixture" in policy.read_text()
                    page.screenshot(path=str(output / "response-order-complete.png"), full_page=True)
                except Exception as error:
                    report.update(passed=False, error=safe_diagnostic(error, owner.authentication), browser_errors=errors)
                    page.screenshot(path=str(output / "failure.png"), full_page=True)
                    (output / "failure-view.txt").write_text(page.locator("body").inner_text())
                    raise
                finally:
                    (output / "browser-results.json").write_text(json.dumps(report, indent=2) + "\n")
                    browser.close()
        finally:
            report["browser_errors"] = errors
        assert report["binary_sha256"] == hashlib.sha256(binary.read_bytes()).hexdigest()
        if app_js:
            assert source == app_js.read_bytes(), "source override changed during the run"
    print(json.dumps({"passed":report["passed"], "checks":report["checks"], "source_override":report["source_override"]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--response-order-only", action="store_true", help="delay real API responses in bounded operation workflows")
    parser.add_argument("--app-js", type=Path, help="explicit source asset override for response-order tests; not embedded-candidate qualification")
    args = parser.parse_args()
    if args.app_js and not args.response_order_only:
        parser.error("--app-js requires --response-order-only")
    if args.response_order_only:
        run_response_order(args.binary.resolve(), args.output.resolve(), args.app_js.resolve() if args.app_js else None)
    else:
        run(args.binary.resolve(), args.output.resolve())
