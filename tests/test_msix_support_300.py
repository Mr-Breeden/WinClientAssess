"""Initial MSIX/APPX tests for WCA v3.0.0-rc1."""
import tempfile
import unittest
import zipfile
from pathlib import Path

from modules.package_manifest import extract_package, inspect_manifest, run_package_manifest

MANIFEST = b"""<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
<Identity Name="Example.Package" Publisher="CN=Example" Version="1.0.0.0" />
<Properties><DisplayName>Example</DisplayName></Properties>
<Dependencies><PackageDependency Name="Example.Framework" MinVersion="1.0.0.0" Publisher="CN=Example" /></Dependencies>
<Applications><Application Id="App" Executable="bin\\Client.exe" EntryPoint="Windows.FullTrustApplication" /></Applications>
<Capabilities><Capability Name="internetClient" /></Capabilities>
</Package>"""

class PackageAssessmentTests(unittest.TestCase):
    def test_manifest_structure(self):
        result = inspect_manifest(MANIFEST)
        self.assertEqual(result["identity"]["Name"], "Example.Package")
        self.assertEqual(result["applications"][0]["Id"], "App")
        self.assertIn("internetClient", result["capabilities"])

    def test_complete_package_and_report(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "example.msix"
            with zipfile.ZipFile(pkg, "w") as z:
                z.writestr("AppxManifest.xml", MANIFEST)
                z.writestr("bin/Client.exe", b"MZ test executable")
            result = run_package_manifest(pkg, root)
            self.assertEqual(result["status"], "PASS")
            report = (root / "package_manifest.txt").read_text(encoding="utf-8")
            self.assertIn("PASS - Declared executable", report)
            self.assertIn("ZIP member CRC checks completed", report)
            dest = root / "extracted"
            dest.mkdir()
            extracted = extract_package(pkg, dest)
            self.assertEqual(extracted["returncode"], 0)
            self.assertTrue((dest / "bin" / "Client.exe").is_file())

    def test_missing_declared_executable_requires_review(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "missing.appx"
            with zipfile.ZipFile(pkg, "w") as z:
                z.writestr("AppxManifest.xml", MANIFEST)
            result = run_package_manifest(pkg, root)
            self.assertEqual(result["status"], "WARN")
            self.assertIn("missing from package inventory", (root / "package_manifest.txt").read_text())

    def test_archive_path_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "traversal.msix"
            with zipfile.ZipFile(pkg, "w") as z:
                z.writestr("../escape.txt", b"do not extract")
            dest = root / "out"
            dest.mkdir()
            with self.assertRaises(ValueError):
                extract_package(pkg, dest)
            self.assertFalse((root / "escape.txt").exists())

    def test_bundle_records_coverage_limitation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "example.msixbundle"
            with zipfile.ZipFile(pkg, "w") as z:
                z.writestr("AppxBundleManifest.xml", MANIFEST)
                z.writestr("example.msix", b"placeholder")
            result = run_package_manifest(pkg, root)
            self.assertEqual(result["status"], "WARN")
            self.assertIn("child manifests require separate assessment",
                          (root / "package_manifest.txt").read_text())

    def test_windows_alias_and_duplicate_member_rejected_before_extract(self):
        for names in (["good.txt", "NUL.txt"], ["File.dll", "file.dll"], ["bad. /payload"], ["folder/file:stream"]):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                pkg = root / "bad.msix"
                dest = root / "out"
                dest.mkdir()
                with zipfile.ZipFile(pkg, "w") as z:
                    for name in names:
                        z.writestr(name, b"data")
                with self.assertRaises(ValueError):
                    extract_package(pkg, dest)
                self.assertEqual(list(dest.iterdir()), [])

    def test_manifest_dtd_is_rejected(self):
        with self.assertRaises(ValueError):
            inspect_manifest(b'<!DOCTYPE Package [<!ENTITY x "bad">]><Package>&x;</Package>')

    def test_manifest_device_and_custom_capabilities(self):
        data = inspect_manifest(b'<Package><Capabilities><DeviceCapability Name="webcam"/><CustomCapability Name="example"/></Capabilities></Package>')
        self.assertEqual(data["capabilities"], ["webcam", "example"])

if __name__ == "__main__":
    unittest.main()
