from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tools.repository_sbom import BOM_NAME, ROOT, generate, main


class RepositorySBOMTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for template in ROOT.glob("kali-linux-*.json"):
            shutil.copyfile(template, self.root / template.name)
        for subdirectory in ("http", "scripts"):
            shutil.copytree(ROOT / subdirectory, self.root / subdirectory)

    def test_inventory_represents_declared_inputs(self):
        bom = generate(self.root)
        components = {component["name"]: component for component in bom["components"]}
        self.assertEqual(set(components), {
            "Packer", "QEMU", "VirtualBox", "VirtualBox Guest Additions",
            "Packer vagrant post-processor", "vagrant.pub", "kali-linux-mini-2.0-amd64.iso",
            "build-essential", "kali-desktop-gnome", "openssh-server",
        })
        installer = components["kali-linux-mini-2.0-amd64.iso"]
        self.assertEqual(installer["version"], "2.0")
        self.assertEqual(installer["hashes"][0]["alg"], "SHA-1")
        self.assertEqual(len(installer["properties"]), 2)
        self.assertNotIn("version", components["openssh-server"])
        self.assertEqual(bom["compositions"][0]["aggregate"], "incomplete")
        unresolved = {entry["value"] for entry in bom["metadata"]["properties"]
                      if entry["name"] == "kali-packer:unresolved-package-selection"}
        self.assertEqual(unresolved, {"linux-image-$arch", "linux-headers-`uname -r`"})

    def test_generation_is_deterministic_and_current(self):
        args = ["--root", str(self.root)]
        self.assertEqual(main(args), 0)
        output = self.root / BOM_NAME
        first = output.read_bytes()
        self.assertEqual(main(args), 0)
        self.assertEqual(output.read_bytes(), first)
        self.assertEqual(main([*args, "--check"]), 0)

    def test_check_fails_for_missing_stale_and_corrupt_inventory(self):
        args = ["--root", str(self.root)]
        with redirect_stderr(StringIO()) as errors:
            self.assertEqual(main([*args, "--check"]), 1)
        self.assertIn("Missing or stale", errors.getvalue())
        self.assertEqual(main(args), 0)
        output = self.root / BOM_NAME
        for contents in (b"not JSON\n", b'{"bomFormat":"CycloneDX","components":[]}\n'):
            with self.subTest(contents=contents), redirect_stderr(StringIO()) as errors:
                output.write_bytes(contents)
                self.assertEqual(main([*args, "--check"]), 1)
                self.assertIn("Missing or stale", errors.getvalue())
                self.assertEqual(output.read_bytes(), contents)

    def test_pinned_package_change_regenerates_component_and_fingerprint(self):
        args = ["--root", str(self.root)]
        self.assertEqual(main(args), 0)
        preseed = self.root / "http/preseed-mini.cfg"
        with preseed.open("a") as stream:
            stream.write("\nd-i pkgsel/include string zlib1g=1:1.2.3-4\n")
        with redirect_stderr(StringIO()):
            self.assertEqual(main([*args, "--check"]), 1)
        self.assertEqual(main(args), 0)
        bom = json.loads((self.root / BOM_NAME).read_bytes())
        package = next(component for component in bom["components"] if component["name"] == "zlib1g")
        self.assertEqual(package["version"], "1:1.2.3-4")
        self.assertEqual(package["purl"], "pkg:deb/kali/zlib1g@1%3A1.2.3-4")
        self.assertEqual(main([*args, "--check"]), 0)

    def test_other_referenced_script_changes_invalidate_inventory(self):
        args = ["--root", str(self.root)]
        self.assertEqual(main(args), 0)
        provisioner = self.root / "scripts/kali/networking.sh"
        with provisioner.open("a") as stream:
            stream.write("\n# Changed provisioning input.\n")
        with redirect_stderr(StringIO()):
            self.assertEqual(main([*args, "--check"]), 1)

    def test_missing_input_fails_generation(self):
        (self.root / "scripts/kali/update.sh").unlink()
        with redirect_stderr(StringIO()) as errors:
            self.assertEqual(main(["--root", str(self.root)]), 1)
        self.assertIn("Missing or unsupported build input", errors.getvalue())
        self.assertFalse((self.root / BOM_NAME).exists())

    def test_conflicting_checksums_fail_generation(self):
        template = self.root / "kali-linux-2.0-amd64-mini.json"
        data = json.loads(template.read_text())
        data["variables"]["iso_checksum"] = "1" * 40
        template.write_text(json.dumps(data))
        with redirect_stderr(StringIO()) as errors:
            self.assertEqual(main(["--root", str(self.root)]), 1)
        self.assertIn("Conflicting declarations", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
