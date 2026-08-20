#!/usr/bin/env bash
# ==============================================================================
# Kursak Official APT Repository Generation Script
# ==============================================================================
# This script constructs a standard Debian APT repository layout:
#
# repo_root/
# ├── dists/
# │   └── stable/
# │       ├── InRelease
# │       ├── Release
# │       ├── Release.gpg
# │       └── main/
# │           ├── binary-all/
# │           │   ├── Packages
# │           │   ├── Packages.gz
# │           │   └── Packages.xz
# │           └── binary-amd64/
# │               ├── Packages
# │               ├── Packages.gz
# │               └── Packages.xz
# ├── pool/
# │   └── main/
# │       └── k/
# │           └── kursak/
# │               └── kursak_<version>_all.deb
# └── kursak-archive-keyring.gpg
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

REPO_DIR="${1:-$ROOT_DIR/apt-repo}"
DEB_BUILD_DIR="${2:-$ROOT_DIR/dist/deb}"
GPG_KEY_ID="${GPG_KEY_ID:-}"

echo "[APT-REPO] Target directory: $REPO_DIR"

# 1. Ensure output structure exists
mkdir -p "$REPO_DIR/pool/main/k/kursak"
mkdir -p "$REPO_DIR/dists/stable/main/binary-all"
mkdir -p "$REPO_DIR/dists/stable/main/binary-amd64"

# 2. Copy all .deb packages into pool
if ls "$DEB_BUILD_DIR"/kursak_*.deb >/dev/null 2>&1; then
    cp -v "$DEB_BUILD_DIR"/kursak_*.deb "$REPO_DIR/pool/main/k/kursak/"
elif ls "$ROOT_DIR"/../kursak_*.deb >/dev/null 2>&1; then
    cp -v "$ROOT_DIR"/../kursak_*.deb "$REPO_DIR/pool/main/k/kursak/"
else
    echo "[APT-REPO][ERROR] No .deb package found in $DEB_BUILD_DIR or parent directory!" >&2
    exit 1
fi

cd "$REPO_DIR"

# 3. Generate Packages indexes
echo "[APT-REPO] Generating Packages index..."
if command -v apt-ftparchive >/dev/null 2>&1; then
    apt-ftparchive packages pool/main > dists/stable/main/binary-all/Packages
elif command -v dpkg-scanpackages >/dev/null 2>&1; then
    dpkg-scanpackages -m pool/main > dists/stable/main/binary-all/Packages
else
    echo "[APT-REPO][ERROR] Neither apt-ftparchive nor dpkg-scanpackages found." >&2
    exit 1
fi

cp dists/stable/main/binary-all/Packages dists/stable/main/binary-amd64/Packages

# Compress Packages indexes
gzip -9c dists/stable/main/binary-all/Packages > dists/stable/main/binary-all/Packages.gz
xz -9c dists/stable/main/binary-all/Packages > dists/stable/main/binary-all/Packages.xz

gzip -9c dists/stable/main/binary-amd64/Packages > dists/stable/main/binary-amd64/Packages.gz
xz -9c dists/stable/main/binary-amd64/Packages > dists/stable/main/binary-amd64/Packages.xz

# 4. Generate Release file
echo "[APT-REPO] Generating Release metadata..."
cat << EOF > dists/stable/Release
Origin: Kursak Security
Label: Kursak Linux Triage & CTI
Suite: stable
Codename: stable
Architectures: all amd64
Components: main
Description: Official Debian APT Repository for Kursak Linux Malware Triage & CTI CLI Tool
Date: $(date -u -R)
EOF

if command -v apt-ftparchive >/dev/null 2>&1; then
    apt-ftparchive release dists/stable >> dists/stable/Release
else
    echo "SHA256:" >> dists/stable/Release
    for file in main/binary-all/Packages main/binary-all/Packages.gz main/binary-all/Packages.xz main/binary-amd64/Packages main/binary-amd64/Packages.gz main/binary-amd64/Packages.xz; do
        if [[ -f "dists/stable/$file" ]]; then
            size=$(stat -c%s "dists/stable/$file")
            sha=$(sha256sum "dists/stable/$file" | cut -d' ' -f1)
            printf " %s %8d %s\n" "$sha" "$size" "$file" >> dists/stable/Release
        fi
    done
fi

# 5. GPG Signing (if GPG key provided or available)
if [[ -n "$GPG_KEY_ID" ]] || gpg --list-secret-keys | grep -q sec; then
    echo "[APT-REPO] Signing repository with GPG..."
    GPG_CMD=(gpg --batch --yes)
    if [[ -n "$GPG_KEY_ID" ]]; then
        GPG_CMD+=(-u "$GPG_KEY_ID")
    fi

    # Detached signature
    "${GPG_CMD[@]}" --detach-sign --armor --output dists/stable/Release.gpg dists/stable/Release
    
    # Inline signature
    "${GPG_CMD[@]}" --clearsign --output dists/stable/InRelease dists/stable/Release

    # Verify GPG signatures
    echo "[APT-REPO] Verifying GPG signatures..."
    gpg --verify dists/stable/Release.gpg dists/stable/Release
    gpg --verify dists/stable/InRelease

    # Export public keyring for installation
    if [[ -n "$GPG_KEY_ID" ]]; then
        gpg --armor --export "$GPG_KEY_ID" > kursak-archive-keyring.gpg
    else
        gpg --armor --export > kursak-archive-keyring.gpg
    fi
else
    echo "[APT-REPO] Notice: GPG secret key not detected. Repository built without signatures (unsigned mode)."
fi

echo "[APT-REPO] Repository generation complete in $REPO_DIR"
