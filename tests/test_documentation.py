"""Documented code must match the installed packages."""

import ast
import re
from importlib.metadata import version
from pathlib import Path
from unittest import TestCase, main

import kinetic_trust_library

ROOT = Path(__file__).resolve().parents[1]
DOCUMENTS = ("README.md", "CONTEXT.md", "docs/native-v3.md", "docs/server.md")


class DocumentationTests(TestCase):
    def test_documented_imports_resolve(self):
        found = 0
        for name in DOCUMENTS:
            text = (ROOT / name).read_text(encoding="utf-8")
            for block in re.findall(r"^```python\n(.*?)^```", text, re.S | re.M):
                flags = ast.PyCF_ALLOW_TOP_LEVEL_AWAIT | ast.PyCF_ONLY_AST
                for node in ast.walk(compile(block, name, "exec", flags)):
                    if isinstance(node, (ast.Import, ast.ImportFrom)):
                        found += 1
                        statement = ast.unparse(node)
                        with self.subTest(document=name, statement=statement):
                            exec(statement, {})
        self.assertGreater(found, 0)

    def test_current_versions_are_stated(self):
        release = version("kinetic-trust-library")
        for name in ("README.md", "CONTEXT.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(document=name):
                self.assertIn(f"`{release}`", text)
                self.assertIn(kinetic_trust_library.KTP_SPEC_TAG, text)
                self.assertNotIn("remain pinned to KTP v2.1.0", text)
                self.assertNotIn("Service 2.1.0 depends on", " ".join(text.split()))


if __name__ == "__main__":
    main()
