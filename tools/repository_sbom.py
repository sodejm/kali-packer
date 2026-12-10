"""Generate a CycloneDX inventory of the declared Kali Packer build inputs."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
from urllib.parse import quote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
BOM_NAME = "repository.cdx.json"
PROJECT_REF = "kali-packer"
HASH_ALGORITHMS = {"sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}
BUILDER_TOOLS = {"qemu": "QEMU", "virtualbox-iso": "VirtualBox"}
APT_SELECTION = re.compile(r"apt(?:-get)?\s+(?:-[\w-]+\s+)*(install|upgrade)\s+(.+)")
DEB_PACKAGE = re.compile(r"([a-z0-9][a-z0-9.+-]*)(?:=([a-zA-Z0-9.:+~\-]+))?")
PRESEED_SELECTION = re.compile(r"d-i\s+pkgsel/include\s+string\s+(.+)")
PRESEED_URL = re.compile(
    r"preseed/url=http://{{\s*\.HTTPIP\s*}}:{{\s*\.HTTPPort\s*}}/([^\s]+\.cfg)"
)


def input_bytes(root, path):
    if (
        path.is_symlink()
        or not path.is_file()
        or not path.resolve().is_relative_to(root)
    ):
        raise ValueError(f"Missing or unsupported build input: {path.name}")
    return path.read_bytes()


def url_component(url, reference_type):
    parsed = urlsplit(url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or not PurePosixPath(parsed.path).name
    ):
        raise ValueError("Expected a literal public HTTP(S) URL for a build input")
    return {
        "type": "file",
        "bom-ref": url,
        "name": PurePosixPath(parsed.path).name,
        "externalReferences": [{"type": reference_type, "url": url}],
    }


def image_component(builder, variables):
    def value(key):
        declared = builder[key]
        variable = re.fullmatch(r"{{user `([\w_]+)`}}", declared)
        return variables[variable[1]] if variable else declared

    image = url_component(value("iso_url"), "distribution")
    algorithm_name = value("iso_checksum_type").lower()
    algorithm = HASH_ALGORITHMS.get(algorithm_name)
    if algorithm is None:
        raise ValueError(f"Unsupported installer checksum algorithm: {algorithm_name}")
    digest = value("iso_checksum").lower()
    digest_length = hashlib.new(algorithm_name).digest_size * 2
    if not re.fullmatch(f"[0-9a-f]{{{digest_length}}}", digest):
        raise ValueError("Invalid installer image checksum")
    image["hashes"] = [{"alg": algorithm, "content": digest}]
    release = re.fullmatch(r"kali-linux-(?:mini-)?([0-9.]+)-[a-z0-9]+\.iso", image["name"])
    if release:
        image["version"] = release[1]
    return image


def tool_component(name):
    return {"type": "application", "bom-ref": f"tool:{name}", "name": name}


def generate(root):
    root = root.resolve()
    templates = sorted(root.glob("kali-linux-*.json"))
    if not templates or list(root.glob("*.pkr.*")):
        raise ValueError("Expected legacy kali-linux-*.json templates. Review new template formats.")

    components = {}
    sources = {}
    properties = []
    preseeds = set()
    scripts = set()

    def add(component, source):
        ref = component["bom-ref"]
        if components.setdefault(ref, component) != component:
            raise ValueError(f"Conflicting declarations for {component['name']}")
        sources.setdefault(ref, set()).add(source.relative_to(root).as_posix())

    def packages(selection, source):
        for name in re.findall(r"(?:[^\s`]|`[^`]*`)+", selection):
            if match := DEB_PACKAGE.fullmatch(name):
                package, version = match.groups()
                purl = f"pkg:deb/kali/{quote(package)}"
                if version:
                    purl += f"@{quote(version, safe='')}"
                component = {"type": "library", "bom-ref": purl, "name": package, "purl": purl}
                if version:
                    component["version"] = version
                add(component, source)
            else:
                properties.append({"name": "kali-packer:unresolved-package-selection", "value": name})

    for path in templates:
        template = json.loads(input_bytes(root, path))
        add(tool_component("Packer"), path)
        if not template["builders"]:
            raise ValueError(f"No builders in {path.name}")
        for builder in template["builders"]:
            add(tool_component(BUILDER_TOOLS[builder["type"]]), path)
            add(image_component(builder, template["variables"]), path)
            if guest_additions := builder.get("guest_additions_path"):
                add({
                    "type": "file",
                    "bom-ref": "file:virtualbox-guest-additions",
                    "name": "VirtualBox Guest Additions",
                    "description": f"Builder-supplied ISO named {guest_additions}",
                }, path)
            boot_command = " ".join(builder["boot_command"])
            preseed = PRESEED_URL.search(boot_command)
            if not preseed:
                raise ValueError(f"No supported local preseed reference in {path.name}")
            preseeds.add(root / builder["http_directory"] / preseed[1])
        for provisioner in template["provisioners"]:
            if provisioner["type"] != "shell" or not provisioner.get("scripts") or "inline" in provisioner:
                raise ValueError(f"Unsupported provisioner in {path.name}")
            scripts.update(root / script for script in provisioner["scripts"])
        for processor in template["post-processors"]:
            processor_type = processor["type"]
            add({
                "type": "library",
                "bom-ref": f"packer:post-processor:{processor_type}",
                "name": f"Packer {processor_type} post-processor",
            }, path)

    for path in sorted(preseeds):
        for line in input_bytes(root, path).decode("utf-8").splitlines():
            if match := PRESEED_SELECTION.fullmatch(line.strip()):
                packages(match[1], path)

    for path in sorted(scripts):
        for line in input_bytes(root, path).decode("utf-8").splitlines():
            line = line.strip().removesuffix(";")
            if match := APT_SELECTION.fullmatch(line):
                packages(match[2], path)
            if match := re.fullmatch(r'pubkey_url="([^"]+)"', line):
                add(url_component(match[1], "other"), path)

    for path in sorted(set(templates) | preseeds | scripts):
        relative = path.relative_to(root).as_posix()
        fingerprint = hashlib.sha256(input_bytes(root, path)).hexdigest()
        properties.append({"name": f"kali-packer:input-sha256:{relative}", "value": fingerprint})

    for ref, component in components.items():
        component["properties"] = [
            {"name": "kali-packer:source", "value": source} for source in sorted(sources[ref])
        ]
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "lifecycles": [{"phase": "pre-build"}],
            "component": {"type": "application", "bom-ref": PROJECT_REF, "name": PROJECT_REF},
            "properties": sorted(properties, key=lambda entry: (entry["name"], entry["value"])),
        },
        "components": [components[ref] for ref in sorted(components)],
        "compositions": [{"aggregate": "incomplete", "assemblies": [PROJECT_REF]}],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if the committed inventory differs.")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository to inventory.")
    args = parser.parse_args(argv)
    output = args.root / BOM_NAME
    try:
        expected = (json.dumps(generate(args.root), indent=2) + "\n").encode("utf-8")
        if output.is_symlink():
            raise ValueError(f"{BOM_NAME} must be a regular file")
        if args.check:
            if not output.is_file() or output.read_bytes() != expected:
                raise ValueError(f"Missing or stale {BOM_NAME}. Run python3 tools/repository_sbom.py.")
        else:
            output.write_bytes(expected)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"CycloneDX SBOM: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
