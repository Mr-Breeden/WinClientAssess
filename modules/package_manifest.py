"""MSIX/APPX package manifest review. Never executes the selected package."""
from __future__ import annotations

import zipfile
import stat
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
    if b"<!doctype" in xml_bytes.lower().replace(b"\x00", b"") or b"<!entity" in xml_bytes.lower().replace(b"\x00", b""):
        raise ValueError("Manifest contains unsupported XML DTD/entity declarations")
    root = ET.fromstring(xml_bytes)
    result = {"identity": {}, "capabilities": [], "applications": [],
              "dependencies": [], "extensions": []}
    for node in root.iter():
        tag = _local(node.tag)
        if tag == "Identity" and not result["identity"]:
            result["identity"] = dict(node.attrib)
        elif tag in ("Capability", "DeviceCapability", "CustomCapability"):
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
            validate_archive_entries(z)
            names = {n.lower(): n for n in z.namelist()}
            manifest_names = [names[k] for k in ("appxmanifest.xml", "appxbundlemanifest.xml")
                              if k in names]
            if not manifest_names:
                manifest_names = [n for n in z.namelist()
                                  if n.lower().endswith("/appxbundlemanifest.xml")]
            if not manifest_names:
                raise ValueError("No recognized root package manifest; package may be malformed")
            if package.suffix.lower() not in BUNDLES:
                corrupted = z.testzip()
                if corrupted is None:
                    lines += ["", "AUTOMATED PACKAGE VALIDATION", "-" * 104,
                              "PASS - ZIP member CRC checks completed; this does not validate the package signature."]
                else:
                    warnings.append("Package archive CRC failed for member: " + corrupted)
                    lines += ["", "AUTOMATED PACKAGE VALIDATION", "-" * 104,
                              "FAIL - ZIP member integrity check did not pass."]
            for name in manifest_names:
                info = z.getinfo(name)
                if info.file_size > 8 * 1024 * 1024:
                    raise ValueError("Package manifest exceeds inspection limit")
                data = inspect_manifest(z.read(name))
                manifest_count += 1
                if package.suffix.lower() not in BUNDLES:
                    members = {p.lower().replace("\\", "/") for p in z.namelist()}
                    entry_points = [a.get("Executable", "").strip().replace("\\", "/")
                                    for a in data["applications"] if a.get("Executable")]
                    for executable in entry_points:
                        present = executable.lower() in members
                        lines.append(("PASS" if present else "REVIEW") +
                                     " - Declared executable " + executable +
                                     (" exists in package" if present else " missing from package inventory"))
                        if not present:
                            warnings.append("Declared application executable was not found in package: " + executable)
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

MAX_ENTRIES = 30000
MAX_TOTAL_UNCOMPRESSED = 8 * 1024 * 1024 * 1024
MAX_RATIO = 1000

def validate_archive_entries(archive):
    """Preflight archive entries before CRC checking or writing files."""
    entries = archive.infolist()
    if len(entries) > MAX_ENTRIES:
        raise ValueError("Package contains too many archive entries")
    total = 0
    seen = set()
    reserved = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
        f"{prefix}{n}" for prefix in ("COM", "LPT") for n in "123456789¹²³"}
    for info in entries:
        name = info.filename.replace("\\", "/")
        parts = name.rstrip("/").split("/")
        if not name or name.startswith("/") or any(
            p in ("", ".", "..") or p.endswith((".", " "))
            or any(ord(c) < 32 or c in '<>:"|?*' for c in p)
            or p.split(".", 1)[0].upper() in reserved for p in parts
        ):
            raise ValueError("Unsafe archive entry path")
        canonical = "/".join(parts).casefold()
        if canonical in seen:
            raise ValueError("Duplicate case-insensitive package member path")
        seen.add(canonical)
        if stat.S_ISLNK((info.external_attr >> 16) & 0xFFFF):
            raise ValueError("Archive contains symbolic link")
        total += info.file_size
        if total > MAX_TOTAL_UNCOMPRESSED:
            raise ValueError("Package exceeds maximum extraction size")
        if info.file_size > 1024 * 1024 and info.file_size > max(info.compress_size, 1) * MAX_RATIO:
            raise ValueError("Suspicious archive compression ratio")
    return entries


def extract_package(package: Path, destination: Path):
    """Extract MSIX/APPX without following links or permitting ZIP-slip paths.

    Bundles keep nested application archives as files for separate inspection.
    """
    written = 0
    total = 0
    seen_paths = set()
    with zipfile.ZipFile(package) as archive:
        entries = validate_archive_entries(archive)
        dest = destination.resolve()
        for info in entries:
            name = info.filename.replace("\\", "/")
            parts = name.rstrip("/").split("/")
            if (not name or name.startswith("/") or
                any(part in ("", ".", "..") or ":" in part or "\\x00" in part for part in parts)):
                raise ValueError("Unsafe archive entry path")
            canonical = "/".join(parts).casefold()
            if canonical in seen_paths:
                raise ValueError("Duplicate case-insensitive package member path")
            seen_paths.add(canonical)
            target = dest.joinpath(*[part for part in parts if part]).resolve()
            if target != dest and dest not in target.parents:
                raise ValueError("Archive path escapes extraction directory")
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise ValueError("Archive contains symbolic link")
            total += info.file_size
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError("Package exceeds maximum extraction size")
            if info.file_size > 1024 * 1024 and info.file_size > max(info.compress_size, 1) * MAX_RATIO:
                raise ValueError("Suspicious archive compression ratio")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as src, target.open("xb") as out:
                copied = 0
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > info.file_size:
                        raise ValueError("Archive entry expanded past declared size")
                    out.write(chunk)
            written += 1
    return {"returncode": 0, "stdout": f"Extracted {written} files ({total} bytes)", "stderr": ""}
