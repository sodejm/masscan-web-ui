import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import generate_sbom as sbom


class InventoryTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name).resolve()
        self.git("init", "--quiet")
        self.add("index.php", b"<?php /* fixture */")
        self.asset_path = "assets/plugins/example.js"
        asset = b"/* Example v1.2.3 */"
        self.add(self.asset_path, asset)
        review = {
            "ref": "example",
            "type": "library",
            "name": "Example",
            "version": "1.2.3",
            "evidence": "Fixture version banner.",
            "paths": (self.asset_path,),
            "fingerprint": sbom.fingerprint([(self.asset_path, hashlib.sha256(asset).hexdigest())]),
        }
        self.enterContext(patch.object(sbom, "BUNDLED", [review]))

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True)

    def add(self, path, contents):
        destination = self.root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(contents)
        self.git("add", "--", path)

    def test_generates_deterministically_and_checks(self):
        sbom.write_or_check(self.root, check=False)
        bom = self.root / sbom.BOM_PATH
        first = bom.read_bytes()
        self.git("add", "--", sbom.BOM_PATH)
        sbom.write_or_check(self.root, check=True)
        sbom.write_or_check(self.root, check=False)
        self.assertEqual(first, bom.read_bytes())
        components = {item["bom-ref"]: item for item in json.loads(first)["components"]}
        self.assertEqual("1.2.3", components["bundled:example"]["version"])
        self.assertNotIn("version", components["runtime:php"])

    def test_rejects_missing_and_modified_bom(self):
        for contents in (None, b"not json", b"{}\n"):
            with self.subTest(contents=contents):
                if contents is not None:
                    (self.root / sbom.BOM_PATH).write_bytes(contents)
                with self.assertRaisesRegex(ValueError, "missing or stale"):
                    sbom.write_or_check(self.root, check=True)

    def test_requires_regeneration_when_tracked_source_changes(self):
        sbom.write_or_check(self.root, check=False)
        self.add("index.php", b"<?php /* changed fixture */")
        with self.assertRaisesRegex(ValueError, "missing or stale"):
            sbom.write_or_check(self.root, check=True)
        sbom.write_or_check(self.root, check=False)
        sbom.write_or_check(self.root, check=True)

    def test_requires_review_when_a_bundled_file_changes(self):
        self.add(self.asset_path, b"/* Example v2.0.0 */")
        with self.assertRaisesRegex(ValueError, "Review the tracked Example files"):
            sbom.write_or_check(self.root, check=False)

    def test_requires_review_when_a_bundled_file_is_removed(self):
        self.git("rm", "--force", "--quiet", "--", self.asset_path)
        with self.assertRaisesRegex(ValueError, "Review the tracked Example files"):
            sbom.write_or_check(self.root, check=False)

    def test_rejects_unclassified_vendor_files(self):
        self.add("assets/plugins/example.js.extra", b"fixture")
        with self.assertRaisesRegex(ValueError, "unclassified vendor files"):
            sbom.write_or_check(self.root, check=False)

    def test_rejects_unmodeled_manifests(self):
        self.add("subdirectory/Composer.json", b"{}")
        with self.assertRaisesRegex(ValueError, "newly tracked dependency manifest"):
            sbom.write_or_check(self.root, check=False)


if __name__ == "__main__":
    unittest.main()
