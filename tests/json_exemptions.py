"""Leaf commands without a ``--json`` object of their own, and why (CLI-5, RSI-7).

``tests/test_cli_json_coverage.py`` walks the parser: every other leaf writes its
own object, published under ``docs/schemas``. The list may only shrink.
"""

#: They run until stopped: there is no result to print.
SERVERS = {
    "ingest serve": "receives events until stopped; `tine ingest verify --json` reads the stream",
    "mcp serve": "stdin and stdout are the MCP connection it answers",
    "mcp-proxy": "stdin and stdout are the MCP connection it relays",
    "ui": "serves the viewer until stopped",
    "witness serve": "answers cosign requests until stopped",
}

#: Agent hooks: stdout is the answer the agent CLI reads, always JSON in its dialect.
HOOK_GATES = dict.fromkeys(
    ("budget gate", "custody gate", "monitor gate", "organism gate"),
    "stdin and stdout are the agent hook's protocol; another object would not be an answer",
)

EXEMPT = {**SERVERS, **HOOK_GATES}
