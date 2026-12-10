"""Generate or check the repository's CycloneDX inventory."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


BOM_PATH = "sbom.cdx.json"
ROOT_REF = "masscan-web-ui"
INVENTORY_FILES = {
    BOM_PATH,
    ".github/workflows/sbom.yml",
    "tests/test_generate_sbom.py",
    "tools/generate_sbom.py",
}
DEPENDENCY_MANIFESTS = {
    "bun.lock", "bun.lockb", "cargo.lock", "cargo.toml", "composer.json",
    "composer.lock", "deno.json", "deno.jsonc", "deno.lock", "gemfile",
    "gemfile.lock", "go.mod", "go.sum", "npm-shrinkwrap.json", "package.json",
    "package-lock.json", "pipfile", "pipfile.lock", "pnpm-lock.yaml", "poetry.lock",
    "pom.xml", "pyproject.toml", "setup.cfg", "setup.py", "uv.lock", "yarn.lock",
}
VENDOR_DIRECTORIES = ("assets/fonts/", "assets/plugins/")

# Each fingerprint binds an observed component to its tracked artifact paths and bytes.
BUNDLED = [
    {
        "ref": "bootstrap",
        "type": "library",
        "name": "Bootstrap",
        "version": "3.3.6",
        "evidence": "Version from the distributed CSS and JavaScript banners.",
        "paths": ("assets/plugins/bootstrap-3.3.6-dist/css/", "assets/plugins/bootstrap-3.3.6-dist/js/"),
        "fingerprint": "de0b9ed5fbb05918e9b8852d20cd8ed909899f6d367a51c3478b70dc7742046c",
    },
    {
        "ref": "glyphicons-halflings",
        "type": "data",
        "name": "GLYPHICONS Halflings",
        "version": "1.009",
        "evidence": "Font files distributed with Bootstrap. Version from the TrueType name table.",
        "paths": ("assets/plugins/bootstrap-3.3.6-dist/fonts/",),
        "fingerprint": "7aca7809ee71ae935b3e1ae96887bdcd84651970701b5fa05db38a286166f917",
    },
    {
        "ref": "font-awesome",
        "type": "library",
        "name": "Font Awesome",
        "version": "3.0",
        "evidence": "Stylesheets and bundled font files. Release version from the CSS banner.",
        "paths": ("assets/plugins/font-awesome/",),
        "fingerprint": "7edf4e9b5ccc9d309a4d6b8949530c5ed53a5e8dc6f2f0deb187001613c9b56d",
    },
    {
        "ref": "jquery",
        "type": "library",
        "name": "jQuery",
        "version": "2.1.4",
        "evidence": "Version from the distributed JavaScript banner.",
        "paths": ("assets/plugins/jquery-2.1.4.min.js",),
        "fingerprint": "23560da531e52c39bd08c8c9a340c7228d7578af8be4dc94c70f45493592810f",
    },
    {
        "ref": "open-sans",
        "type": "data",
        "name": "Open Sans",
        "version": "1.10",
        "evidence": "Five bundled font styles. Version from the TrueType name tables.",
        "paths": ("assets/fonts/open-sans/",),
        "fingerprint": "6009e141f9dfb30fc251264367d435c02c0c3a2e6126ea3c599f60694968b8a9",
    },
]
RUNTIME = [
    ("php", "application", "PHP", "PHP interpreter for the web application."),
    ("dom", "library", "PHP ext-dom", "DOMDocument in export.php."),
    ("json", "library", "PHP ext-json", "json_encode in lib/mysql/class.mysql.php."),
    ("mysqli", "library", "PHP ext-mysqli", "mysqli functions in lib/mysql/class.mysql.php."),
    ("simplexml", "library", "PHP ext-simplexml", "SimpleXML in import.php."),
    ("mysql", "application", "MySQL Server", "Database server declared in the README."),
]


def git(*args, cwd=None):
    return subprocess.check_output(["git", *args], cwd=cwd)


def fingerprint(entries):
    encoded = json.dumps(entries, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def inventory(root):
    entries = []
    for record in git("ls-files", "--stage", "-z", cwd=root).split(b"\0"):
        if not record:
            continue
        metadata, raw_path = record.split(b"\t", maxsplit=1)
        mode, _, stage = metadata.decode("ascii").split()
        path = raw_path.decode("utf-8")
        if stage != "0" or mode not in {"100644", "100755"}:
            raise ValueError(f"Unsupported Git index entry for {path!r} (mode {mode}, stage {stage})")
        if path in INVENTORY_FILES:
            continue
        source = root / path
        if source.resolve(strict=True) != source or not source.is_file():
            raise ValueError(f"Expected a regular file at {path!r}")
        name = source.name.lower()
        if name in DEPENDENCY_MANIFESTS or (name.startswith("requirements") and name.endswith(".txt")):
            raise ValueError(f"Review and model the newly tracked dependency manifest {path!r}")
        with source.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        entries.append((path, mode, digest))
    return sorted(entries)


def matches_path(path, selectors):
    return any(path.startswith(item) if item.endswith("/") else path == item for item in selectors)


def bundled_components(entries):
    vendor = {
        path: digest
        for path, _, digest in entries
        if path.startswith(VENDOR_DIRECTORIES) and Path(path).name != ".DS_Store"
    }
    components = []
    for item in BUNDLED:
        matched = [
            (path, vendor.pop(path))
            for path in sorted(vendor)
            if matches_path(path, item["paths"])
        ]
        actual = fingerprint(matched)
        if not matched or actual != item["fingerprint"]:
            raise ValueError(f"Review the tracked {item['name']} files and metadata (found fingerprint {actual})")
        components.append({
            "type": item["type"],
            "bom-ref": f"bundled:{item['ref']}",
            "name": item["name"],
            "version": item["version"],
            "description": item["evidence"],
            "properties": [{"name": "masscan-web-ui:bundled-files-sha256", "value": actual}],
        })
    if vendor:
        raise ValueError(f"Review and model unclassified vendor files: {', '.join(sorted(vendor))}")
    return components


def generate(entries):
    components = bundled_components(entries)
    components += [
        {"type": kind, "bom-ref": f"runtime:{ref}", "name": name, "description": evidence}
        for ref, kind, name, evidence in RUNTIME
    ]
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": ROOT_REF, "name": ROOT_REF},
            "properties": [
                {"name": "masscan-web-ui:tracked-file-count", "value": str(len(entries))},
                {"name": "masscan-web-ui:tracked-tree-sha256", "value": fingerprint(entries)},
            ],
        },
        "components": components,
        "dependencies": [{"ref": ROOT_REF, "dependsOn": [item["bom-ref"] for item in components]}],
        "compositions": [{"aggregate": "incomplete", "assemblies": [ROOT_REF]}],
    }


def write_or_check(root, check):
    bom = root / BOM_PATH
    if bom.is_symlink():
        raise ValueError(f"{BOM_PATH} must be a regular file")
    generated = (json.dumps(generate(inventory(root)), indent=2) + "\n").encode("utf-8")
    if check:
        if not bom.is_file() or bom.read_bytes() != generated:
            raise ValueError(f"{BOM_PATH} is missing or stale. Run python3 tools/generate_sbom.py.")
    else:
        bom.write_bytes(generated)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare with the committed inventory")
    args = parser.parse_args()
    try:
        root = Path(git("rev-parse", "--show-toplevel").decode().rstrip("\n")).resolve()
        write_or_check(root, args.check)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
