# Repository SBOM

[`repository.cdx.json`](repository.cdx.json) is a CycloneDX 1.6 inventory of
the inputs declared by the legacy Kali Packer templates. To regenerate and
verify it from the repository root, use Python 3.10 or later.

```sh
python3 tools/repository_sbom.py
python3 tools/repository_sbom.py --check
python3 -B -m unittest discover -s tests
```

The inventory records the templates' default installer ISO and declared
checksum, the build tools and VirtualBox Guest Additions, the Vagrant
post-processor and public key, and the literal APT package selections in
referenced preseed and shell files. SHA-256 fingerprints tie the inventory
to the templates and every referenced preseed and provisioner script. The
check fails if the committed inventory is missing or differs from regeneration.

The inventory represents the pre-build phase and marks assembly coverage as
incomplete. The ISO checksum comes from the templates and has not been
verified against a downloaded image. Versions are omitted when the inputs
leave them unspecified, and kernel package selectors evaluated at guest
runtime are recorded as unresolved. The inventory excludes implicit package
sets, packages selected dynamically by APT, transitive dependencies, inactive
provider branches, and the contents of the ISO and generated boxes. The
generator reads local files and neither builds a box nor downloads any inputs.
Review the generator's coverage when adding new template formats or
provisioning syntax.
