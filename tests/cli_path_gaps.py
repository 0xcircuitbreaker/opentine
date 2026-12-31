"""The leaf commands without a test for one of their paths, and why. It may only shrink.

``tests/test_cli_paths.py`` fails for a leaf that is missing from both this list and
``tests/data/cli_paths.json``, for an entry here that a test now covers, and unless
``CEILING`` is the number of entries. Lower it with every entry you remove. A new command
gets tests, not an entry.
"""

from __future__ import annotations

SUCCESS, FAILURE, JSON, JSON_FAILURE = "success", "failure", "json", "json-failure"

#: Group words that print the list of their commands, exit 0, and take no ``--json``.
LISTS = (
    "repo", "repo integrate", "repo op", "repo storage", "safety", "share", "share link",
    "study", "trust", "trust bundle", "trust policy", "trust root",
)  # fmt: skip
#: Group words that only say which commands they need (a usage error), without ``--json``.
USAGE = ("agent", "git", "key", "share bundle", "trust proxy")
#: They print no result: they serve until stopped (``tests/json_exemptions.py``).
SERVERS = ("ingest serve", "mcp serve", "mcp-proxy", "serve", "trust witness serve", "ui")
#: Agent hooks: the answer is a decision on stdout with exit 0, whatever went wrong.
HOOKS = ("budget gate", "safety monitor gate", "safety organism gate", "trust custody gate")
#: Git runs them from a hook or a prompt, where a failure must not stop anything.
QUIET = ("git push-runs", "git share-line")
#: They read what is there and answer with an empty list when there is nothing.
READS = (
    "agent keys", "agent touched", "code-graph", "dataset canary-list", "disable", "doctor",
    "lineage archive", "lineage graph", "lineage index", "policy list", "redact rules",
    "repo op watch", "repo storage reindex", "safety compliance list", "safety incident rules",
    "schema list", "search", "serve token list",
)  # fmt: skip


def _each(names: tuple[str, ...], why: str) -> dict[str, str]:
    return {f"tine {name}": why for name in names}


GAPS: dict[str, dict[str, str]] = {
    SUCCESS: {
        **_each(USAGE, "it only says which command to add"),
        **_each(("mcp serve",), "driven by a child process in tests/test_mcp_serve.py"),
        **_each(("mcp-proxy",), "driven by a child process in tests/test_mcp_proxy.py"),
        **_each(("trust proxy migrate",), "tests/test_signer_backends.py needs an ssh-agent"),
    },
    FAILURE: {
        **_each(LISTS, "it lists its commands and cannot fail"),
        **_each(HOOKS, "an agent hook answers with exit 0"),
        **_each(QUIET, "a git hook or prompt goes on when it fails"),
        **_each(READS, "no input that it refuses is tested yet"),
        **_each(("media image",), "a provider's refusal is not tested through the command yet"),
    },
    JSON: {
        **_each((*LISTS, *USAGE), "a group word takes no --json"),
        **_each(SERVERS, "a server has no result to print"),
        **_each(("trust proxy migrate",), "tests/test_signer_backends.py needs an ssh-agent"),
        **_each(("trust witness submit",), "tested as text only"),
    },
    JSON_FAILURE: {
        **_each((*LISTS, *USAGE, "plugins", "serve"), "a group word takes no --json"),
        **_each(HOOKS, "an agent hook answers with exit 0"),
        **_each(QUIET, "a git hook or prompt goes on when it fails"),
        **_each(READS, "no input that it refuses is tested yet"),
        **_each(
            ("agent scaffold", "harnesses", "media image", "media speech", "trust policy list"),
            "its failure is tested as text at most",
        ),  # fmt: skip
    },
}
CEILING = {SUCCESS: 8, FAILURE: 37, JSON: 25, JSON_FAILURE: 48}
