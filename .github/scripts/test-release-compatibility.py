#!/usr/bin/env python3
import importlib.util
import gzip
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
from unittest.mock import patch
import re
import unittest
import zipfile

SPEC = importlib.util.spec_from_file_location("compatibility", Path(__file__).with_name("release-compatibility.py"))
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
ROOT = Path(__file__).resolve().parents[2]
# Runs on the release runner's python3 (3.10), so no tomllib here either.
VERSION = re.search(r'^\[workspace\.package\]\nversion = "([^"]+)"$', (ROOT / "Cargo.toml").read_text(), re.M).group(1)


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.artifacts = Path(self.temp.name)
        self.binaries = {target: f"inert fixture: {target}".encode("ascii") for target in MODULE.TARGETS}
        for target, payload in self.binaries.items():
            if target.endswith("windows-msvc"):
                with zipfile.ZipFile(self.artifacts / f"tirith-{target}.zip", "w") as archive:
                    archive.writestr("tirith.exe", payload)
            else:
                self.tar(target)

    def tar(self, target, name="tirith", duplicate=False):
        with tarfile.open(self.artifacts / f"tirith-{target}.tar.gz", "w:gz") as archive:
            entry = tarfile.TarInfo(name)
            payload = self.binaries[target]
            entry.size = len(payload)
            archive.addfile(entry, io.BytesIO(payload))
            if duplicate:
                archive.addfile(entry, io.BytesIO(payload))

    def test_complete_payload_and_version_are_bound_without_execution(self):
        result = MODULE.build(ROOT, self.artifacts, VERSION)
        self.assertEqual(set(result["targets"]), set(MODULE.TARGETS))
        self.assertEqual(result["version"], VERSION)
        self.assertEqual(result["mcp_lock_authorize_versions"], [8])
        self.assertEqual(result["state_contract_versions"], [1, 2])
        for target, payload in self.binaries.items():
            suffix = ".zip" if target.endswith("windows-msvc") else ".tar.gz"
            path = self.artifacts / f"tirith-{target}{suffix}"
            with self.subTest(target=target):
                self.assertEqual(result["targets"][target], {
                    "archive": path.name,
                    "archive_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "binary_sha256": hashlib.sha256(payload).hexdigest(),
                })
        self.assertEqual(result, MODULE.build(ROOT, self.artifacts, VERSION))
        with self.assertRaisesRegex(ValueError, "workspace"):
            MODULE.build(ROOT, self.artifacts, "999.0.0")

    def test_workspace_version_is_read_only_from_the_workspace_package_table(self):
        self.assertEqual(MODULE.workspace_version((ROOT / "Cargo.toml").read_text()), VERSION)
        manifest = '[package]\nversion = "9.9.9"\n\n[workspace.package]\nedition = "2021"\nversion = "1.2.3"  # release\n\n[dependencies]\nversion = "8.8.8"\n'
        self.assertEqual(MODULE.workspace_version(manifest), "1.2.3")
        for broken in ('[package]\nversion = "1.2.3"\n',
                       '[workspace.package]\nversion = "1.2.3"\nversion = "1.2.4"\n'):
            with self.subTest(broken=broken), self.assertRaisesRegex(ValueError, "uniquely"):
                MODULE.workspace_version(broken)

    def test_state_contract_is_bound_to_persisted_format_source(self):
        result = MODULE.contract(ROOT, VERSION)
        self.assertEqual(set(result), {
            "schema_version", "version", "policy_read_versions", "mcp_lock_read_versions",
            "mcp_lock_authorize_versions", "legacy_trust_read_versions",
            "scoped_grant_read_versions", "state_contract_versions",
        })
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["state_contract_versions"], [1, 2])
        # The retired per-surface inventory, feature and rule fields (including
        # local-leaf npm routes) carry no compatibility contract.
        self.assertFalse([name for name in result if name.startswith(("npm_", "persisted", "features"))])
        original = MODULE.source_constant
        for changed in ("SCHEMA", "PROTOCOL", "SCHEMA_VERSION", "POLICY_SEMANTICS_VERSION",
                        "RECEIPT_SCHEMA_VERSION", "ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION",
                        "OFFLINE_RECEIPT_SCHEMA_VERSION", "OFFLINE_ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION",
                        "STATE_CONTRACT_VERSION"):
            def replaced(source, name):
                return 99 if name == changed else original(source, name)
            with self.subTest(changed=changed), patch.object(MODULE, "source_constant", replaced):
                with self.assertRaisesRegex(ValueError, "persisted state implementation changed"):
                    MODULE.contract(ROOT, VERSION)
        for changed in ("CURRENT_SCHEMA_VERSION", "MCP_LOCK_FORMAT_VERSION", "STORE_VERSION"):
            def replaced(source, name):
                return 99 if name == changed else original(source, name)
            with self.subTest(changed=changed), patch.object(MODULE, "source_constant", replaced):
                with self.assertRaisesRegex(ValueError, "format implementation changed"):
                    MODULE.contract(ROOT, VERSION)

    def test_unreviewed_reader_lists_cannot_claim_the_current_state_contract(self):
        original = MODULE.source_readers
        for changed, versions in (
            ("STATE_CONTRACT_READ_VERSIONS", (1,)),
            ("STATE_CONTRACT_READ_VERSIONS", (2,)),
            ("STATE_CONTRACT_READ_VERSIONS", (1, 2, 3)),
            ("SHELL_RECEIPT_READ_VERSIONS", (3, 4)),
            ("SHELL_RECEIPT_READ_VERSIONS", (5, 6)),
            ("SHELL_RECEIPT_READ_VERSIONS", (3, 4, 5, 5)),
            ("SHELL_RECEIPT_READ_VERSIONS", (3, 4, 5, 6, 7)),
        ):
            def replaced(source, name, constants):
                return versions if name == changed else original(source, name, constants)
            with self.subTest(changed=changed, versions=versions), patch.object(MODULE, "source_readers", replaced):
                with self.assertRaisesRegex(ValueError, "persisted state implementation changed"):
                    MODULE.build(ROOT, self.artifacts, VERSION)

    def test_missing_or_substituted_archive_changes_evidence(self):
        before = MODULE.build(ROOT, self.artifacts, VERSION)
        target = MODULE.TARGETS[-1]
        archive = self.artifacts / f"tirith-{target}.zip"
        with zipfile.ZipFile(archive, "a") as output:
            output.comment = b"repacked without changing the executable"
        repacked = MODULE.build(ROOT, self.artifacts, VERSION)["targets"][target]
        original = before["targets"][target]
        self.assertNotEqual(original["archive_sha256"], repacked["archive_sha256"])
        self.assertEqual(original["binary_sha256"], repacked["binary_sha256"])
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("tirith.exe", b"substituted")
        after = MODULE.build(ROOT, self.artifacts, VERSION)["targets"][target]
        self.assertEqual(after["archive_sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
        self.assertEqual(after["binary_sha256"], hashlib.sha256(b"substituted").hexdigest())
        archive.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            MODULE.build(ROOT, self.artifacts, VERSION)

    def test_ambiguous_and_escaping_tar_members_are_refused(self):
        target = MODULE.TARGETS[0]
        self.tar(target, duplicate=True)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            MODULE.build(ROOT, self.artifacts, VERSION)
        self.tar(target, name="../tirith")
        with self.assertRaisesRegex(ValueError, "escapes"):
            MODULE.build(ROOT, self.artifacts, VERSION)

    def test_zip_symbolic_link_cannot_claim_binary_identity(self):
        target = MODULE.TARGETS[-1]
        with zipfile.ZipFile(self.artifacts / f"tirith-{target}.zip", "w") as archive:
            entry = zipfile.ZipInfo("tirith.exe")
            entry.external_attr = (0o120777 << 16)
            archive.writestr(entry, "elsewhere")
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            MODULE.build(ROOT, self.artifacts, VERSION)

    def test_oversized_declared_member_is_refused_before_decompression(self):
        target = MODULE.TARGETS[0]
        entry = tarfile.TarInfo("tirith")
        entry.size = MODULE.BINARY_CAP + 1
        with gzip.open(self.artifacts / f"tirith-{target}.tar.gz", "wb") as stream:
            stream.write(entry.tobuf())
            stream.write(bytes(1024))
        with self.assertRaisesRegex(ValueError, "expands"):
            MODULE.build(ROOT, self.artifacts, VERSION)

    def test_zip_special_file_and_windows_drive_member_are_refused(self):
        target = MODULE.TARGETS[-1]
        path = self.artifacts / f"tirith-{target}.zip"
        with zipfile.ZipFile(path, "w") as archive:
            entry = zipfile.ZipInfo("tirith.exe")
            entry.external_attr = (0o010600 << 16)
            archive.writestr(entry, b"not a regular executable")
        with self.assertRaisesRegex(ValueError, "special file"):
            MODULE.build(ROOT, self.artifacts, VERSION)
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("C:/tirith.exe", b"not a root executable")
        with self.assertRaisesRegex(ValueError, "escapes"):
            MODULE.build(ROOT, self.artifacts, VERSION)


if __name__ == "__main__":
    unittest.main()
