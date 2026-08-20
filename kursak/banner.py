"""Startup banner for the Kursak CLI.

Renders a professional security-tool banner using Rich. The banner is
automatically suppressed in non-interactive contexts (CI, piped output,
--version flag, structured output formats).
"""

from __future__ import annotations

import os
import sys

from rich.console import Console
from rich.text import Text

from kursak import __version__

# ── ASCII logo ────────────────────────────────────────────────────────────
# Compact block-letter logo, fits within 48 columns.  Designed for
# readability on both dark and light terminal backgrounds.

_LOGO_LINES: tuple[str, ...] = (
    " ╦╔═╦ ╦╦═╗╔═╗╔═╗╦╔═",
    " ╠╩╗║ ║╠╦╝╚═╗╠═╣╠╩╗",
    " ╩ ╩╚═╝╩╚═╚═╝╩ ╩╩ ╩",
)

_TAGLINE = "Linux Malware Triage & DFIR Toolkit"
_REPO_URL = "https://github.com/gorkms/kursak"
_LICENSE = "MIT"
_SEPARATOR = "─" * 48


# ── CI / non-interactive detection ────────────────────────────────────────

_CI_ENV_VARS: frozenset[str] = frozenset(
    {
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "JENKINS_URL",
        "CIRCLECI",
        "TRAVIS",
        "BUILDKITE",
        "TF_BUILD",
        "CODEBUILD_BUILD_ID",
    }
)


def _is_ci() -> bool:
    """Return True when running inside a known CI environment."""
    return any(os.environ.get(var) for var in _CI_ENV_VARS)


def should_show_banner(argv: list[str] | None = None) -> bool:
    """Decide whether the banner should be rendered.

    Returns False when:
    * stdout is not a TTY (piped / redirected output)
    * a known CI environment variable is set
    * the ``--version`` flag is present
    * structured output formats are requested (``--report json`` etc.)
    * the ``NO_BANNER`` environment variable is set
    """
    if os.environ.get("NO_BANNER", "").strip():
        return False

    if not sys.stdout.isatty():
        return False

    if _is_ci():
        return False

    args = argv if argv is not None else sys.argv[1:]
    args_lower = [a.lower() for a in args]

    # Suppress for --version / version sub-command
    if "--version" in args_lower or (args_lower and args_lower[0] == "version"):
        return False

    # Suppress when user explicitly requests structured output
    for fmt_flag in ("--report", "--format", "-f"):
        if fmt_flag in args_lower:
            idx = args_lower.index(fmt_flag)
            if idx + 1 < len(args_lower) and args_lower[idx + 1] in ("json", "html"):
                return False

    return True


def render_banner(console: Console | None = None) -> None:
    """Print the startup banner to *console* (defaults to stderr).

    Uses ``Console(stderr=True)`` by default so the banner never pollutes
    machine-parsable stdout when commands emit JSON or structured data.
    """
    if console is None:
        console = Console(stderr=True)

    console.print()

    # Logo — use a muted cyan that works on both dark and light backgrounds
    for line in _LOGO_LINES:
        logo_text = Text(line, style="bold cyan")
        console.print(logo_text, justify="left")

    console.print()
    console.print(Text(_SEPARATOR, style="dim"))
    console.print()
    console.print(Text("  Kursak", style="bold"))
    console.print(Text(f"  {_TAGLINE}", style="dim"))
    console.print()
    console.print(Text(f"  Version  :  {__version__}", style="dim"))
    console.print(Text(f"  GitHub   :  {_REPO_URL}", style="dim"))
    console.print(Text(f"  License  :  {_LICENSE}", style="dim"))
    console.print()
    console.print(Text(_SEPARATOR, style="dim"))
    console.print()
