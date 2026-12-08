"""MSIX/APPX package manifest review. Never executes the selected package."""
from __future__ import annotations

import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from utils.assessment_layout import artifact_path
from utils.report_format import header, kv

PACKAGES = {".msix", ".appx", ".msixbundle", ".appxbundle"}
BUNDLES = {".msixbundle", ".appxbundle"}

def _local(tag):
    return tag.rsplit("}", 1)[-1]

def inspect_manifest(xml_bytes):
    if len(xml_bytes) > 8 * 1024 * 1024:
        raise ValueError("Package manifest exceeds 8 MiB inspection limit")
    root = ET.fromstring(xml_bytes)
    result = {"identity": {}, "capabilities": [], "applications": [],
              "dependencies": [], "extensions": []}
    for node in root.iter():
        tag = _local(node.tag)
        if tag == "Identity" and not result["identity"]:
            result["identity"] = dict(node.attrib)
        elif tag == "Capability":
            result["capabilities"].append(node.attrib.get("Name", "Unknown"))
        elif tag == "Application":
            result["applications"].append(dict(node.attrib))
        elif tag == "PackageDependency":
            result["dependencies"].append(dict(node.attrib))
        elif tag == "Extension":
            result["extensions"].append(dict(node.attrib))
    return result

def run_package_manifest(package: Path, assessment_dir: Path):
    package = Path(package)
    if package.suffix.lower() not in PACKAGES:
        return {"status": "NOT APPLICABLE", "details": "Not an MSIX/APPX package"}
    lines = header("Windows Client Assessment - MSIX / APPX Package Manifest",
                   ["Static package metadata only; manifest declarations are not proof of exploitability."], 104)
    warnings = []
    manifest_count = 0
    try:
        with zipfile.ZipFile(package) as z:
            names = {n.lower(): n for n in z.namelist()}
            manifest_names = [names[k] for k in ("appxmanifest.xml", "appxbundlemanifest.xml")
                              if k in names]
            if not manifest_names:
                manifest_names = [n for n in z.namelist()
                                  if n.lower().endswith("/appxbundlemanifest.xml")]
            if not manifest_names:
                raise ValueError("No recognized root package manifest; package may be malformed")
            for name in manifest_names:
                info = z.getinfo(name)
                if info.file_size > 8 * 1024 * 1024:
                    raise ValueError("Package manifest exceeds inspection limit")
                data = inspect_manifest(z.read(name))
                manifest_count += 1
                lines += ["", "MANIFEST", "-" * 104, kv("Manifest", name)]
                for key, value in sorted(data["identity"].items()):
                    lines.append(kv("Identity " + key, value))
                for section in ("capabilities", "applications", "dependencies", "extensions"):
                    lines += ["", section.upper(), "-" * 104]
                    values = data[section]
                    lines += [f"  {item}" for item in values[:100]] if values else ["  None declared"]
                    if len(values) > 100:
                        warnings.append(section + " truncated in report")
                capnames = [x.lower() for x in data["capabilities"]]
                if "runfulltrust" in capnames:
                    lines += ["", "REVIEW: runFullTrust is declared; assess the actual process trust context."]
                if any(x in capnames for x in ("broadfilesystemaccess", "allowelevation")):
                    lines += ["", "REVIEW: Broad filesystem/elevation capability declared; validate granted access."]
            if package.suffix.lower() in BUNDLES:
                lines += ["", "BUNDLE CONTENTS", "-" * 104]
                lines += ["  " + n for n in z.namelist()
                          if n.lower().endswith((".msix", ".appx"))][:100]
                warnings.append("Bundle child manifests require separate assessment; this review covers bundle metadata")
    except (OSError, zipfile.BadZipFile, ET.ParseError, ValueError, RuntimeError) as exc:
        warnings.append(f"Manifest inspection failed: {type(exc).__name__}: {exc}")
    if warnings:
        lines += ["", "COVERAGE LIMITATIONS", "-" * 104] + ["  " + x for x in warnings]
    artifact_path(assessment_dir, "package_manifest.txt").write_text(
        "\n".join(str(x) for x in lines).rstrip() + "\n", encoding="utf-8")
    return {"status": "WARN" if warnings else "PASS",
            "details": f"{manifest_count} manifest(s) reviewed; {len(warnings)} limitation(s)",
            "coverage_gap": bool(warnings)}
