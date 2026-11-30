"""Portable source/archive checks: no Linux imports, account or installation."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import zipfile

SCRIPTS = Path(__file__).absolute().parents[1]
spec = importlib.util.spec_from_file_location("workbench_package_portable", SCRIPTS / "workbench-package.py")
PACKAGE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(PACKAGE)


class PackageTests(unittest.TestCase):
    def test_exact_current_source_binding_and_reproducible_crlf_archive(self):
        source = {name: raw.replace(b"\r\n", b"\n") for name, raw in PACKAGE.sources().items()}
        raw, provenance = PACKAGE.bundle(source)
        windows = {name: value.replace(b"\n", b"\r\n") for name, value in source.items()}
        self.assertEqual(PACKAGE.bundle(windows)[0], raw)
        native = {name: value.decode("utf-8") for name, value in windows.items()}
        native["workbench-package.py"] = (SCRIPTS / "workbench-package.py").read_text()
        self.assertEqual(PACKAGE.bundle(native)[0], raw)
        with patch.object(PACKAGE.zipfile.sys, "platform", "win32"):
            self.assertEqual(PACKAGE.bundle(native)[0], raw)
        pin = json.loads(source["workbench-SOURCE.json"])
        service = source["workbench-session.py"].replace(b"\r\n", b"\n")
        self.assertIn(b"def service_identity(self):", service)
        self.assertEqual(hashlib.sha256(service).hexdigest(), pin["sha256"])
        self.assertNotEqual(pin["sha256"], pin["derived_from"]["sha256"])
        self.assertNotIn("service_commit", provenance)
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            self.assertEqual(set(archive.namelist()), {"__main__.py", "workbench_session.py", "SOURCE.json", "provenance.json"})
            self.assertTrue(all(item.create_system == 3 for item in archive.infolist()))
            self.assertEqual(archive.read("workbench_session.py"), service)
            for name, digest in provenance["sha256"].items():
                self.assertEqual(hashlib.sha256(archive.read(name)).hexdigest(), digest)
        source["workbench-session.py"] += b"\n# unexpected change\n"
        with self.assertRaisesRegex(ValueError, "source binding"):
            PACKAGE.bundle(source)


if __name__ == "__main__":
    unittest.main()
