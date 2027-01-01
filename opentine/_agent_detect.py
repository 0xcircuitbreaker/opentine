"""Which agent CLIs are present on this machine, for ``tine doctor``.

An agent counts as present when its binary is on ``PATH`` or its documented
user directory exists. Each row says how opentine can capture it: per-turn hooks
(``tine enable``), a session importer (``tine import --from-default-location``),
or both. :func:`capture_states` also reads its hook file for what is installed.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

NOT_SET_UP = "no hook installed"
NO_HOOKS = "has no hooks, import by hand"


def _home(variable: str, default: str) -> Path:
    value = os.environ.get(variable)
    return Path(value).expanduser() if value else Path.home() / default


def agents() -> list[tuple[str, str, Path, str]]:
    """``(name, binary, user directory, capture)`` for every supported agent CLI."""
    gemini = os.environ.get("GEMINI_CLI_HOME")
    return [
        ("claude-code", "claude", _home("CLAUDE_CONFIG_DIR", ".claude"), "hooks+import"),
        ("codex", "codex", _home("CODEX_HOME", ".codex"), "hooks+import"),
        ("gemini", "gemini", (Path(gemini).expanduser() if gemini else Path.home()) / ".gemini",
         "hooks+import"),
        ("copilot", "copilot", _home("COPILOT_HOME", ".copilot"), "hooks"),
        ("droid", "droid", Path.home() / ".factory", "hooks"),
        ("antigravity", "agy", Path.home() / ".gemini" / "antigravity-cli", "hooks"),
        ("pi", "pi", _home("PI_CODING_AGENT_DIR", os.path.join(".pi", "agent")), "import"),
    ]  # fmt: skip


def capture_states() -> list[tuple[str, str]]:
    """``(name, state)`` for each agent CLI found here: which opentine hooks it runs."""
    from opentine._enable_shims import SHIM_MARKER
    from opentine.commands.enable import ENABLE_AGENTS, _config
    from opentine.commands.hook_agents import MARKER

    found = []
    for name, binary, folder, _capture in agents():
        if not (shutil.which(binary) or folder.is_dir()):
            continue
        if name not in ENABLE_AGENTS:
            found.append((name, NO_HOOKS))
            continue
        path = _config(name)
        try:
            text = path.read_text("utf-8", "replace") if path.is_file() else ""
        except OSError:
            text = ""  # no hook is known to be there
        kinds = ((MARKER, "session-end import"), (SHIM_MARKER, "per-turn capture"))
        state = " and ".join(kind for mark, kind in kinds if mark in text)
        found.append((name, state or NOT_SET_UP))
    return found


__all__ = ["NOT_SET_UP", "NO_HOOKS", "agents", "capture_states"]
