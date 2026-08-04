# Kursak Release Policy & Verification Manual

This document details the security posture, cryptographic signatures, artifact integrity, and verification workflows for **Kursak** release builds.

---

## 1. Release Security Architecture

Every release of Kursak undergoes strict multi-stage verification:

1. **Deterministic Build Pipeline**: Artifacts (`.whl`, `.tar.gz`, `.deb`) are compiled via isolated PEP 517 environments (`hatchling`) and standard Debian `pybuild`.
2. **Debian Policy Compliance (Lintian)**: All `.deb` packages are validated using `lintian` prior to publication.
3. **Cryptographic Signatures**: Release checksums are signed with the Kursak GPG release key.
4. **Software Bill of Materials (SBOM)**: SPDX (`kursak-sbom.spdx.json`) and CycloneDX (`kursak-sbom.cyclonedx.json`) SBOMs are generated for every build.
5. **SLSA Provenance**: Build attestations adhere to SLSA (Supply-chain Levels for Software Artifacts) framework specifications.

---

## 2. Verifying Release Integrity

### Option A: Verifying SHA256 Checksums via GPG

Download the release artifacts, `SHA256SUMS`, and `SHA256SUMS.gpg` from GitHub Releases:

```bash
# 1. Import the Kursak Release GPG Key
curl -fsSL https://gorkms.github.io/kursak/kursak-archive-keyring.gpg | gpg --import

# 2. Verify the signature on the SHA256SUMS file
gpg --verify SHA256SUMS.gpg SHA256SUMS

# 3. Verify the checksums of downloaded binaries
sha256sum --check SHA256SUMS
```

### Option B: Verifying Debian Package Installation via APT

When installing via the official APT repository, APT automatically verifies the GPG `InRelease` signature:

```bash
sudo apt update && sudo apt install kursak
```

APT will reject packages if signatures fail or hashes mismatch.

---

## 3. Software Bill of Materials (SBOM)

Each release includes machine-readable SBOMs:
- **SPDX Standard**: `kursak-sbom.spdx.json`
- **CycloneDX Standard**: `kursak-sbom.cyclonedx.json`

Analyze dependencies using `syft` or `grype`:

```bash
grype sbom:kursak-sbom.spdx.json
```
