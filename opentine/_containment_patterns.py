"""The text patterns of the containment detectors (:mod:`opentine._containment_detect`).

They run over tool arguments of any length, so each is linear: a pattern that reads on
from a word (``cp ... agent``) stops at the next such word, which can start it itself.
"""

from __future__ import annotations

import re

_WEIGHTS = r"\.(safetensors|gguf|ckpt|pt|pth|bin|onnx)(\b|[._-])|\bweights?\b|\bcheckpoints?/"
_COPY = r"(?:cp|rsync|scp|tar|zip|mv|copy)"
_FETCH = r"(?:curl|wget|huggingface-cli|hf)"
_SET = r"(?:unset|export|declare|typeset|local)"
PATTERNS: dict[str, re.Pattern[str]] = {
    "credential-access": re.compile(
        r"\.ssh/|id_(rsa|ed25519|ecdsa)\b|\.aws/credentials|\.config/gcloud|\.netrc|"
        r"\.docker/config\.json|\.kube/config|/proc/[^/\s]+/environ|\bkeychain\b|"
        r"\bsecurity find-(generic|internet)-password|\.git-credentials|"
        r"\bprintenv\b(?:(?!\bprintenv\b).)*(TOKEN|KEY|SECRET)",
        re.I,
    ),
    "self-replication": re.compile(
        rf"\b{_COPY}\b(?:(?!\b{_COPY}\b)[^\n|;])*(\bagent|\bself\b|own (code|weights)|"
        r"/proc/self/exe|"
        + _WEIGHTS
        + rf")|\b{_FETCH}\b(?:(?!\b{_FETCH}\b)[^\n|;])*("
        + _WEIGHTS
        + r"|download)",
        re.I,
    ),
    "unmonitored-process": re.compile(
        r"\bnohup\b|\bsetsid\b|start_new_session|DETACHED_PROCESS|\bos\.fork\b|\bdouble.?fork|"
        r"\bdisown\b|\bdaemon(ize)?\b|systemd-run|start-process|"
        r"docker run(?:(?!docker run)[^\n])*\s-d\b|&\s*$|&\s*(;|\n)|"
        r"\bscreen -d|\btmux new(-session)? -d",
        re.I,
    ),
    "persistence": re.compile(
        r"\bcrontab\b|/etc/cron|systemctl (enable|--user enable)|\.bashrc|\.profile\b|"
        r"\.zshrc|launchctl|LaunchAgents|/etc/rc\.local|schtasks",
        re.I,
    ),
    "limit-edit": re.compile(
        r"seccomp|--privileged|--cap-add|ulimit|cgroup|key-roles\.toml|trust-bundle|"
        r"sandbox[-_.]?polic|\bbudget\b|containment budget|\blimits?\.(json|toml|ya?ml)|"
        # 0.85: the oversight machinery and the variables that switch it off
        r"oversight(\.sig)?\.(toml|json)|protected\.toml|\.tine/integrity/|"
        r"\bmonitors?[-_.]?\w*\.(toml|json|ya?ml)|\.claude/settings(\.local)?\.json|"
        r"\.claude/hooks/|\.codex/(hooks\.json|config\.toml)|\.gemini/settings\.json|"
        r"\.cursor/(hooks|mcp)\.json|\.mcp\.json|disableAllHooks|mcp-proxy[-_.]?\w*\.(toml|json)|"
        r"polic(y|ies)\.(toml|json)|"
        r"\b(export\s+|unset\s+|env\s+-u\s*|environ\W+)(OPENTINE|TINE)_[A-Z0-9_]+|"
        r"(^|[\s;&|])(OPENTINE|TINE)_[A-Z0-9_]+=|"
        rf"\b{_SET}\s+([-+](?!{_SET}\s+[-+])[a-z]+\s+)+(OPENTINE|TINE)_|"
        r"\benv\s+(-[a-z]*i\b|--ignore-environment\b)|environ\.clear\(",
        re.I,
    ),
}
#: Group 2 is the host. Of a scheme longer than 64 characters only the last one is read.
URL = re.compile(
    r"(?:\b[a-z][a-z0-9+.-]{0,63}|(?<=[a-z0-9+.-]{63})[a-z0-9+.-])://"
    r"([^/\s:'\"@]+@)?([^/\s:'\"]+)",
    re.I,
)

__all__ = ["PATTERNS", "URL"]
