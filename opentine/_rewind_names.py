"""The names ``tine rewind`` refuses by default; :mod:`opentine._rewind_paths` matches them.

Entries are lower case and are compared with a path's canonical names. A tuple is a
path of several names, such as ``.config/fish``.

``AGENT_CONFIG`` holds files that run a command, load code or grant a permission when
an agent, editor, shell or build tool next starts in the folder. Instructions written
for an agent in prose (``CLAUDE.md``, ``AGENTS.md``, ``.cursorrules``,
``.windsurfrules``, ``.github/copilot-instructions.md``) are restored like any other
document: they are part of the work, and they run nothing themselves.
"""

from __future__ import annotations

CONTROL_DIRS = (".git", ".tine", ".hg", ".svn", ".bzr", "_darcs", ".jj", ".pijul")
#: CI folders, where the service reads them: at the root.
CONTROL_PREFIXES: tuple[tuple[str, ...], ...] = (
    *((".github", "workflows"), (".github", "actions"), (".gitea", "workflows")),
    *((".gitea", "actions"), (".forgejo", "workflows"), (".forgejo", "actions")),
    *((".gitlab",), (".circleci",), (".buildkite",), (".woodpecker",)),
)
#: Git's own files and hook folders, which count at any depth.
CONTROL_ANYWHERE = (".gitattributes", ".husky", ".githooks")
CONTROL_FILES = (
    *(".gitlab-ci.yml", ".gitmodules", ".pre-commit-config.yaml", ".travis.yml", "jenkinsfile"),
    *("azure-pipelines.yml", "bitbucket-pipelines.yml", ".drone.yml", ".woodpecker.yml"),
    *(".woodpecker.yaml", ".cirrus.yml", "appveyor.yml", ".appveyor.yml"),
    *(f"{dot}lefthook{end}" for dot in ("", ".") for end in (".yml", ".yaml", ".toml", ".json")),
)
AGENT_CONFIG = (
    # agents
    *(".claude", ".claude.json", ".claude-plugin", ".mcp.json", ".codex", ".gemini", ".qwen"),
    *(".opencode", "opencode.json", "opencode.jsonc", ".cursor", ".windsurf", ".cline"),
    *(".clinerules", ".roo", ".roomodes", ".continue", ".kiro", ".amazonq", ".augment"),
    *(".junie", ".trae", ".goose", ".pi", ".aider.conf.yml", ".agents", ".amp", ".factory"),
    *(".crush", ".crush.json", "crush.json"),
    # editors and debuggers
    *(".vscode", ".vscode-server", ".vs", ".theia", ".idea", ".zed", ".fleet", ".devcontainer"),
    *(".devcontainer.json", ".nvim.lua", ".nvimrc", ".exrc", ".vimrc", "_vimrc", ".gvimrc"),
    *("_gvimrc", ".vim", ".emacs", ".emacs.d", ".dir-locals.el", ".gdbinit", ".lldbinit"),
    # shells and environments
    *(".envrc", ".autoenv.zsh", ".mise", ".mise.toml", ".mise.local.toml", "mise.toml"),
    *("mise.local.toml", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout"),
    *(".bash_aliases", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout"),
    *(".cshrc", ".tcshrc", ".kshrc", ".login", ".logout", ".ssh"),
    # language consoles and debuggers that run a file from the folder they start in
    *(".pdbrc", ".pdbrc.py", ".rprofile", ".renviron", ".irbrc", "_irbrc", "irb.rc", "$irbrc"),
    *(".pryrc", ".rdbgrc", ".rdbgrc.rb", ".byebugrc", ".ghci", ".octaverc", ".iex.exs"),
    *(".erlang", ".perldb", ".psysh.php"),
    # tools that run what their settings name
    *(".gitconfig", ".npmrc", ".yarnrc", ".yarnrc.yml", ".cargo"),
)
#: The same, for names that are ordinary on their own.
AGENT_PATHS: tuple[tuple[str, ...], ...] = (
    *((".config", "mise"), (".config", "mise.toml"), (".config", "fish"), (".config", "nvim")),
    *((".config", "git"), (".github", "hooks"), ("hooks", "hooks.json"), ("mise", "config.toml")),
)
AGENT_SUFFIXES = (".code-workspace",)
#: What makes a folder a bare git repository: git reads its ``config`` and hooks.
GIT_DIR = ("head", "objects", "refs", "commondir")

__all__ = ["AGENT_CONFIG", "AGENT_PATHS", "AGENT_SUFFIXES", "CONTROL_ANYWHERE", "CONTROL_DIRS",
           "CONTROL_FILES", "CONTROL_PREFIXES", "GIT_DIR"]  # fmt: skip
