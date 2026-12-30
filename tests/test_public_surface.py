"""The Service facade exposes only its approved composition contracts."""

from importlib.util import find_spec
import hashlib
from pathlib import Path
import subprocess
import sys
import tomllib
import unittest

import kinetic_trust_service


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

SERVICE_EXPORTS = {"Invocation", "evaluate_invocation", "revalidate_invocation"}

EXPECTED_SERVICE_NOTICE = """Kinetic Trust Service 3.0.0.dev0
Copyright 2026 Tamed Autonomy LLC

This independent package is not an official KTP SDK. It is designed for use with
Kinetic Trust Library 3.0.0.dev0, which implements against the Kinetic Trust
Protocol (KTP) v3.0.0 specification at commit
34408d4a77834fa32fec87c9dc5ce484b06401ba.
NMCITRA does not certify, maintain, or endorse this implementation. The package
has composition helpers and unfinished server programs. It is not a complete KTP
deployment, and it makes no claim of conformance.

The operator of a deployment answers for its sensors, declared rules, records,
keys and people, and for everything that docs/duties.md does not show as done by
the server programs.

---

Kinetic Trust Protocol (KTP)
Copyright 2025-2026 Chris Perkins.

KTP was developed under the New Mexico Cyber Intelligence & Threat Response
Alliance (NMCITRA).

Canonical source:
https://github.com/nmcitra/ktp-rfc

Preferred attribution:
Chris Perkins, "Kinetic Trust Protocol (KTP): RFC Series,"
Version 3.0.0, December 10, 2026.
https://github.com/nmcitra/ktp-rfc

This notice identifies the provenance of the KTP specification and its
architectural terminology. It does not claim exclusive ownership of general
ideas, standard engineering concepts, or independently developed methods.

See PROVENANCE.md for the full attribution and citation norms this project
asks of downstream use:
https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/PROVENANCE.md
"""


class PublicSurfaceTests(unittest.TestCase):
    def test_project_metadata_is_exact(self) -> None:
        with (REPOSITORY_ROOT / "pyproject.toml").open("rb") as stream:
            metadata = tomllib.load(stream)
        project = metadata["project"]
        self.assertEqual(project["name"], "kinetic-trust-service")
        with self.subTest(metadata="version"):
            self.assertEqual(project["version"], "3.0.0.dev0")
        with self.subTest(metadata="dependencies"):
            self.assertEqual(
                project["dependencies"],
                ["kinetic-trust-library[v3-proofs]==3.0.0.dev0"],
            )
        self.assertEqual(
            project["optional-dependencies"],
            {"server": ["h2>=4.4,<5", "httpcore[asyncio,http2]>=1.0.9,<2"]},
        )
        self.assertEqual(
            project["scripts"],
            {
                "ktp-admin": "kinetic_trust_service.server.admin:main",
                "ktp-agent": "kinetic_trust_service.server.agent_command:main",
                "ktp-enforce": "kinetic_trust_service.server.enforcement.app:main",
                "ktp-oracle": "kinetic_trust_service.server.oracle.app:main",
                "ktp-recorder": "kinetic_trust_service.server.recorder.app:main",
                "ktp-repair": "kinetic_trust_service.server.repair.command:main",
                "ktp-sensor": "kinetic_trust_service.server.sense_command:main",
                "ktp-supervise": "kinetic_trust_service.server.supervise_command:main",
                "ktp-vouch": "kinetic_trust_service.server.vouch.command:main",
                "ktp-zone": "kinetic_trust_service.server.published:main",
            },
        )
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertEqual(project.get("license-files"), ["LICENSE", "NOTICE"])
        self.assertIn(
            "Programming Language :: Python :: 3.11",
            project["classifiers"],
        )
        self.assertIn(
            "Programming Language :: Python :: 3.12",
            project["classifiers"],
        )
        self.assertIn(
            "Programming Language :: Python :: 3.13",
            project["classifiers"],
        )
        self.assertIn(
            "Programming Language :: Python :: 3.14",
            project["classifiers"],
        )

    def test_project_python_support_is_exact(self) -> None:
        with (REPOSITORY_ROOT / "pyproject.toml").open("rb") as stream:
            project = tomllib.load(stream)["project"]
        self.assertEqual(project["requires-python"], ">=3.11")
        self.assertEqual(
            {
                item
                for item in project["classifiers"]
                if item.startswith("Programming Language :: Python :: 3.")
            },
            {
                f"Programming Language :: Python :: 3.{minor}"
                for minor in range(11, 16)
            },
        )

    def test_license_and_notice_sources_are_present_and_identify_the_service(self) -> None:
        license_path = REPOSITORY_ROOT / "LICENSE"
        notice_path = REPOSITORY_ROOT / "NOTICE"
        self.assertTrue(license_path.is_file())
        self.assertTrue(notice_path.is_file())
        license_bytes = license_path.read_bytes()
        notice_text = notice_path.read_text(encoding="utf-8")
        self.assertEqual(len(license_bytes), 11358)
        self.assertEqual(
            hashlib.sha256(license_bytes).hexdigest(),
            "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
        )
        self.assertEqual(notice_text, EXPECTED_SERVICE_NOTICE)

    def test_sdist_source_allowlist_is_exact(self) -> None:
        with (REPOSITORY_ROOT / "pyproject.toml").open("rb") as stream:
            metadata = tomllib.load(stream)
        self.assertEqual(
            metadata["tool"]["hatch"]["build"]["targets"]["sdist"].get(
                "only-include"
            ),
            [
                "pyproject.toml",
                "README.md",
                "CONTEXT.md",
                "LICENSE",
                "NOTICE",
                "src/kinetic_trust_service",
            ],
        )

    def test_maintained_docs_publish_support_and_a_durable_context_link(self) -> None:
        readme = (REPOSITORY_ROOT / "README.md").read_text(encoding="utf-8")
        context = (REPOSITORY_ROOT / "CONTEXT.md").read_text(encoding="utf-8")
        link = (
            "https://github.com/tamed-autonomy/kinetic-trust-service/"
            "blob/main/CONTEXT.md"
        )
        self.assertIn("CPython 3.11 through 3.15", readme)
        self.assertIn("CPython 3.11 through 3.15", context)
        self.assertNotIn("3.11 through 3.14", readme)
        self.assertNotIn("3.11 through 3.14", context)
        self.assertIn(link, readme)
        self.assertNotIn("](CONTEXT.md)", readme)

    def test_root_and_focused_exports_are_exact_and_identical(self) -> None:
        self.assertEqual(set(kinetic_trust_service.__all__), SERVICE_EXPORTS)
        self.assertEqual(tuple(kinetic_trust_service.__all__), tuple(sorted(SERVICE_EXPORTS)))
        for name in SERVICE_EXPORTS:
            owner = kinetic_trust_service.v3
            self.assertIs(getattr(kinetic_trust_service, name), getattr(owner, name))
        self.assertFalse(hasattr(kinetic_trust_service, "SensorPluginHost"))
        self.assertFalse(hasattr(kinetic_trust_service, "SensorPluginError"))
        for removed in ("plugins", "evidence", "issuance"):
            self.assertIsNone(find_spec("kinetic_trust_service." + removed))

    def test_the_package_works_without_the_packages_of_the_server(self):
        script = """
import sys
sys.modules["h2"] = sys.modules["httpcore"] = None
import kinetic_trust_service, kinetic_trust_service.v3.local
import kinetic_trust_service.server.admin, kinetic_trust_service.server.published
from importlib import import_module
for name in ("web", "client"):
    try:
        import_module("kinetic_trust_service.server.common." + name)
    except ImportError as error:
        assert "kinetic-trust-service[server]" in str(error), error
    else:
        raise AssertionError(name + " needs no other package")
"""
        attempt = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True
        )
        self.assertEqual(attempt.returncode, 0, attempt.stderr)

    def test_a_library_build_that_is_too_old_is_named_at_import(self):
        """Both builds declare the same prerelease version.

        Supervision evidence came with the last of the changes that Service needs.
        """
        script = """
import dataclasses, kinetic_trust_library
from kinetic_trust_library import NativeEvaluationResult as current
kept = [f.name for f in dataclasses.fields(current) if f.name != "supervision_evidence"]
older = dataclasses.make_dataclass("NativeEvaluationResult", kept)
kinetic_trust_library.NativeEvaluationResult = older
import kinetic_trust_service.v3.local
"""
        attempt = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True
        )
        self.assertNotEqual(attempt.returncode, 0)
        self.assertIn("ImportError", attempt.stderr)
        self.assertIn("newer build of kinetic-trust-library", attempt.stderr)


if __name__ == "__main__":
    unittest.main()
