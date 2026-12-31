"""The review runner: ``tine review run --fleet`` on every push (0.55).

One runner, packaged once (``deploy/review-runner``), runs hosted or
self-hosted. A mirror sync or a forge webhook hands it a push (``ref``,
``before``, ``after``, ``at``, optionally the pushed ``run``); it then

1. reviews the change with the reviewer fleet (:mod:`opentine._review_fleet`),
   every finding an existing ``opentine.review-finding`` whose time is the
   push time, so a deterministic fleet signs the same bytes in either mode;
2. runs the evals the runner config names (:mod:`opentine._eval_ci`), existing
   ``tine-eval-verdict/1`` verdicts;
3. signs the existing admission VSA (``verification_summary/v1``) over the
   pushed run, ``PASSED`` only when no critical finding is open and every eval
   passed; ``OPENTINE_EVALS_PASSED`` is recorded only when evals ran.

The config decides what the runner's key signs for, so it is the operator's and
is read from outside the pushed tree, and so are the evals config, the datasets
and the scorers it names (:func:`find_config`); ``--trust-tree`` is for a tree
that is the operator's own.

All three are signed by the runner's own key, a published, rotatable service
identity labelled ``review runner`` (:func:`identity`). It is a third-party
opinion and **never trusted by default**: a finding counts only when the
Review lists the key as a reviewer, and a gate only when the user's gate
policy names it (:func:`gate_policy` with no trusted runner trusts nothing).

Model credentials are the user's own: the config names the
environment variables holding them, which reach the reviewers and the eval
judges (a ``[[model]]`` named after an ``llm-judge`` provider) and never the
report. The model endpoints listed there are the only egress the sandbox
allows (:mod:`opentine._runner_sandbox`); the policy's digest is recorded in
every step's evidence. The report carries the push's cost: the reviewers'
plus the eval judges' calls. Hosted mode refuses to start unless the reviewers
sit behind the documented network sandbox
(:func:`opentine._runner_sandbox.require_network_sandbox`).
"""

from __future__ import annotations

import base64
import os
import re
import tomllib
from pathlib import Path
from typing import Any

from opentine import _runner_sandbox as sandbox
from opentine import _safe_write
from opentine._eval_ci_source import Source, inside

CONFIG = Path(".tine") / "runner.toml"
MODES = ("hosted", "self-hosted")
TRIGGERS = ("mirror-sync", "webhook")
_ENV = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
_WHEN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_RUN = re.compile(r"run:sha256:([0-9a-f]{64})")
_REV = re.compile(r"[0-9a-f]{7,64}")


def load_config(path: Path) -> dict[str, Any]:
    """``{"models": [{name, endpoint, credential_env}], "evals": path | None}``."""
    data = tomllib.loads(path.read_text("utf-8")) if path.is_file() else {}
    if set(data) - {"model", "runner"}:
        raise ValueError("runner.toml holds only [runner] and [[model]] tables")
    models = []
    for row in data.get("model", []):
        if not isinstance(row, dict) or set(row) - {"name", "endpoint", "credential_env"}:
            raise ValueError(
                "a [[model]] has name, endpoint and credential_env only "
                "(credentials stay in the environment, never in the file)"
            )
        env = row.get("credential_env")
        if env is not None and not (isinstance(env, str) and _ENV.fullmatch(env)):
            raise ValueError(f"credential_env must name an environment variable: {env!r}")
        sandbox.endpoint(str(row.get("endpoint", "")))
        models.append({"name": str(row.get("name", "")), "endpoint": row["endpoint"],
                       "credential_env": env})  # fmt: skip
    runner = data.get("runner", {})
    if not isinstance(runner, dict) or set(runner) - {"evals"}:
        raise ValueError("[runner] takes only evals")
    return {"models": models, "evals": runner.get("evals")}


def find_config(tree: Path, given: str | None, *, trust_tree: bool = False) -> dict[str, Any]:
    """:func:`load_config`, plus ``base``: the directory its paths are relative to."""
    path = Path(given) if given else tree / CONFIG
    if inside(path, tree) and not trust_tree:
        if given is None and not path.is_file():
            return {**load_config(path), "base": None}  # nothing to run beyond the fleet
        raise ValueError(
            f"{path} is in the pushed tree, which may not configure its own review: keep the "
            "runner and evals configs outside it and pass --config, or pass --trust-tree when "
            "the tree is your own"
        )
    return {**load_config(path), "base": tree if inside(path, tree) else path.resolve().parent}


def _evals_source(tree: Path, config: dict[str, Any], private: tuple[Path, ...]) -> Any:
    """``(evals config, where its datasets and scorers are)``."""
    base = Path(config.get("base") or tree)
    target = (base / config["evals"]).resolve()
    own = inside(base, tree)
    if own and not inside(target, tree):
        raise ValueError("[runner] evals must be a path inside the repository")
    if not own and inside(target, tree):
        raise ValueError("[runner] evals must not be in the pushed tree")
    return target, Source(tree if own else target.parent, python=True, private=private)


def check_trigger(event: Any) -> dict[str, Any]:
    """A push from a mirror sync or a forge webhook, checked."""
    if not isinstance(event, dict) or event.get("source") not in TRIGGERS:
        raise ValueError(f"a trigger is a push whose source is one of {', '.join(TRIGGERS)}")
    if not (isinstance(event.get("at"), str) and _WHEN.fullmatch(event["at"])):
        raise ValueError("the trigger's at must be an RFC 3339 UTC time")
    if not isinstance(event.get("ref"), str) or not event["ref"]:
        raise ValueError("the trigger names the pushed ref")
    for name in ("before", "after"):
        value = event.get(name)
        if value is not None and not (isinstance(value, str) and _REV.fullmatch(value)):
            raise ValueError(f"the trigger's {name} must be a commit id")
    run = event.get("run")
    if run is not None and not (isinstance(run, str) and _RUN.fullmatch(run)):
        raise ValueError("the trigger's run must be a run:sha256: oid")
    # only the push's own fields travel on: a webhook body may carry anything else
    return {k: event[k] for k in ("source", "ref", "before", "after", "at", "run") if k in event}


def identity(key: Any, previous: list[bytes] = ()) -> dict[str, Any]:  # type: ignore[assignment]
    """The runner's published service identity; *previous* keys it was rotated from."""
    from opentine._signing_pins import key_fingerprint

    raw = key.public_key().public_bytes_raw()
    return {"label": sandbox.LABEL, "algorithm": "ed25519", "public_key": raw.hex(),
            "public_key_b64url": base64.urlsafe_b64encode(raw).decode().rstrip("="),
            "fingerprint": key_fingerprint(raw), "trusted_by_default": False,
            "rotated_from": [key_fingerprint(old) for old in previous]}  # fmt: skip


def gate_policy(trusted: list[bytes], *, evals: int = 1, levels: tuple[str, ...] = ()) -> dict:
    """A merge gate policy trusting exactly the runner keys in *trusted* (maybe none)."""
    from opentine._merge_gates import FORMAT
    from opentine._signing_pins import key_fingerprint

    vsa = None
    if trusted:  # every trusted runner key, so a VSA from a rotated key still counts
        keys = [base64.urlsafe_b64encode(raw).decode().rstrip("=") for raw in trusted]
        vsa = {"key": keys[0], "keys": keys[1:], "levels": list(levels), "policy": "",
               "resource": ""}  # fmt: skip
    signers = [key_fingerprint(raw) for raw in trusted]  # empty: no verdict counts
    return {"format": FORMAT, "vsa": vsa, "evals": {"min": evals, "signers": signers},
            "approvals": None}  # fmt: skip


def _vsa(
    key: Any, event: dict[str, Any], subject: str, passed: bool, evals: bool, policy: str
) -> dict:
    from opentine.intoto import sign_statement
    from opentine.remote._vsa import build_vsa

    levels = ["OPENTINE_REVIEWED"] + (["OPENTINE_EVALS_PASSED"] if passed and evals else [])
    statement = build_vsa("runner", event["ref"], subject, levels,
                          verifier="opentine:review-runner",
                          policy={"uri": "opentine:review-runner/sandbox", "digest": policy},
                          time_verified=event["at"])  # fmt: skip
    statement["predicate"]["verificationResult"] = "PASSED" if passed else "FAILED"
    return sign_statement(statement, key)


def _cost(review: dict[str, Any], evals: dict[str, Any] | None) -> dict[str, Any]:
    """The push's cost: the reviewers' recorded costs plus the eval judges' calls."""
    from decimal import Decimal

    judged = Decimal(evals["cost"]) if evals else Decimal(0)
    total = Decimal(review["cost"]["total"]) + judged
    return {**review["cost"], "total": str(total), "evals": str(judged)}


def run_push(repo: Any, review_id: str, fleet: Any, key: Any, event: dict[str, Any], *,
             config: dict[str, Any], mode: str, out: Path,
             key_id: str | None = None,
             private: tuple[Path, ...] = ()) -> dict[str, Any]:  # fmt: skip
    """Review, evaluate and attest one push; the report every step's evidence."""
    import hashlib

    from opentine import _review_run
    from opentine._eval_ci import run_ci
    from opentine._review_fleet import run_fleet

    if mode not in MODES:
        raise ValueError(f"mode is one of {', '.join(MODES)}")
    if mode == "hosted":
        sandbox.require_network_sandbox(dict(os.environ))
    event = check_trigger(event)
    models = config["models"]
    names = [m["credential_env"] for m in models if m["credential_env"]]
    document = sandbox.policy([m["endpoint"] for m in models], names)
    digest = sandbox.digest(document)
    credentials = {name: os.environ[name] for name in names if name in os.environ}
    root = Path(repo.worktree)
    with sandbox.EgressGuard(document):
        text = _review_run.context(root, event.get("before"), None)
        review = run_fleet(repo, review_id, fleet, key, key_id, text,
                           extra_env=credentials, created_at=event["at"])  # fmt: skip
        evals = None
        if config["evals"]:
            target, source = _evals_source(root, config, private)
            judges = {m["name"]: credentials[m["credential_env"]] for m in models
                      if m["credential_env"] in credentials}  # fmt: skip
            evals = run_ci(target, key, out / "evals", repo_path=root,
                           created_at=event["at"], credentials=judges,
                           source=source)  # fmt: skip
    signed = review.pop("signed")
    critical = any(r["severity"] == "critical" for r in signed)
    passed = not critical and (evals is None or evals["ok"])
    subject = event.get("run") or "diff:sha256:" + hashlib.sha256(text.encode()).hexdigest()
    vsa = _vsa(key, event, subject, passed, evals is not None, digest)
    _safe_write.make_dir(out)
    result = "PASSED" if passed else "FAILED"
    found = {"findings": [r["finding_id"] for r in signed]}
    steps = [{"step": "review", "evidence": {"sandbox_policy": digest, **found}},
             {"step": "evals", "evidence": {"sandbox_policy": digest,
                                            "ok": None if evals is None else evals["ok"]}},
             {"step": "attest", "evidence": {"sandbox_policy": digest, "subject": subject,
                                             "result": result}}]  # fmt: skip
    return {"mode": mode, "trigger": event, "identity": identity(key), "sandbox": document,
            "sandbox_policy": digest, "review": review, "evals": evals, "vsa": vsa,
            "credentials": {n: n in credentials for n in names}, "cost": _cost(review, evals),
            "steps": steps}  # fmt: skip


__all__ = ["CONFIG", "MODES", "TRIGGERS", "check_trigger", "find_config", "gate_policy",
           "identity", "load_config", "run_push"]  # fmt: skip
