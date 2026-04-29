#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Prerequisites (Ubuntu/Debian packages):
# sudo apt update
# sudo apt install -y build-essential debhelper dh-python python3-all \
#                     python3-build python3-installer python3-setuptools \
#                     python3-wheel devscripts lintian
# 
# Note: Due to hatchling and pyproject.toml usage, also ensure these are installed:
# sudo apt install -y pybuild-plugin-pyproject python3-hatchling
# ==============================================================================

# Helper functions for colored output
info() { echo -e "\e[34m[INFO]\e[0m $1"; }
success() { echo -e "\e[32m[SUCCESS]\e[0m $1"; }
error() { echo -e "\e[31m[ERROR]\e[0m $1" >&2; exit 1; }
warning() { echo -e "\e[33m[WARNING]\e[0m $1"; }

# 1. Check if running in project root
if [[ ! -f "pyproject.toml" ]] || [[ ! -d "debian" ]]; then
    error "This script must be run from the project root directory (where pyproject.toml and debian/ exist)."
fi

# Parse CLI options
RUN_LINTERS=false
RUN_LINTIAN=false

while [[ $# -gt 0 ]]; do
  case $1 in
    --lint)
      RUN_LINTERS=true
      shift
      ;;
    --lintian)
      RUN_LINTIAN=true
      shift
      ;;
    *)
      warning "Unknown option: $1"
      info "Usage: $0 [--lint] [--lintian]"
      exit 1
      ;;
  esac
done

# 2. Clean old build artifacts
info "Cleaning old build artifacts..."
rm -rf build/ dist/deb/ .pytest_cache/
find . -type d -name "__pycache__" -exec rm -rf {} +
find . -type f -name "*.pyc" -delete

# 3. Run Python tests
info "Running Python tests (pytest)..."
if command -v pytest >/dev/null 2>&1; then
    # We use python -m pytest to ensure it runs in the current environment
    python3 -m pytest tests/ || error "Tests failed! Fix tests before building."
else
    warning "pytest not found in current environment. Tests will be skipped here (dh_auto_test may still run them)."
fi

# 4. Run optional linters
if [[ "$RUN_LINTERS" == "true" ]]; then
    info "Running linters (ruff and mypy)..."
    if command -v ruff >/dev/null 2>&1; then
        ruff check . || error "Ruff linter failed."
    else
        warning "ruff not found. Skipping."
    fi
    
    if command -v mypy >/dev/null 2>&1; then
        mypy kursak/ || error "Mypy type checking failed."
    else
        warning "mypy not found. Skipping."
    fi
fi

# 5. Build .deb with dpkg-buildpackage
info "Building Debian package..."
# -us -uc : Do not sign source or changes
# -b      : Binary-only build (no source package generation, best for local tests)
if ! dpkg-buildpackage -us -uc -b; then
    error "dpkg-buildpackage failed! Check the build output for details."
fi

# 6. Copy generated .deb to dist/deb/ and print filename
info "Copying generated .deb files to dist/deb/ ..."
mkdir -p dist/deb

# dpkg-buildpackage generates artifacts in the parent directory (../)
DEB_FILES=(../kursak_*.deb)
if [[ ${#DEB_FILES[@]} -eq 0 ]] || [[ ! -f "${DEB_FILES[0]}" ]]; then
    error "Could not find generated .deb file in the parent directory."
fi

for deb_file in "${DEB_FILES[@]}"; do
    cp "$deb_file" dist/deb/
    BASENAME=$(basename "$deb_file")
    success "Generated package: dist/deb/$BASENAME"
    
    # 7. Optional lintian check
    if [[ "$RUN_LINTIAN" == "true" ]]; then
        info "Running lintian on $BASENAME..."
        if command -v lintian >/dev/null 2>&1; then
            # Using -i for more info, -I for informational tags
            lintian -i -I "dist/deb/$BASENAME" || warning "Lintian found issues in $BASENAME."
        else
            warning "lintian not installed. Run 'sudo apt install lintian' to use this feature."
        fi
    fi
done

success "Build process completed successfully."
