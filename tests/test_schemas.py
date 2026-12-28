"""0.45: published JSON Schemas, ``tine schema``, ``tine help --json``.

Every ``--json`` output driven here must validate against the CLI envelope and,
when one is published, its own schema (``_schemas.COMMAND_SCHEMAS``); the
in-house validator is cross-checked against ``jsonschema`` when it is
installed. ``docs/schemas`` must be exactly what ``scripts/gen_schemas.py``
renders.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from opentine import _jsonschema, cli
from opentine import schemas as _schemas
from opentine._lineage import variant_id
from opentine.commands.removed import INTERNAL
from opentine.core import Run, RunStatus, StepKind
from tests.cli_files_schemas import DRIVEN_FILES
from tests.monitor_fixture import SPEC, record_online, trajectories

_R1 = "sha256:26f3cfc4e47f703666721413ce07c50f3565672f4aecc104a59835e7fc70b52e"  # label_helpers R1

ROOT = Path(__file__).resolve().parents[1]
EVOLVE_FIXTURE = (ROOT / "tests" / "fixtures" / "evolve" / "dgm.tar").as_posix()
MIXED_CODE = (ROOT / "tests" / "fixtures" / "mixed_replay" / "incident_fixed.py").as_posix()
GEPA_RUN = (ROOT / "tests" / "fixtures" / "optimizers" / "gepa").as_posix()  # 0.98
GOLDEN_RUN = "run:sha256:38820f030c6cb27f0a456f9effb39d95eb341644ae3dc83a18eb047ad22b79db"
GOLDEN = ROOT / "tests" / "fixtures" / "compat" / "v0_5_0" / "repo"
REPORT_VECTORS = ROOT / "tests" / "fixtures" / "redaction_report" / "vectors.json"


def _tine(monkeypatch, capsys, *argv: str) -> tuple[int, str]:
    monkeypatch.setattr(sys, "argv", ["tine", *argv])
    code = 0
    try:
        cli.main()
    except SystemExit as exc:
        code = int(exc.code or 0) if not isinstance(exc.code, str) else 1
    return code, capsys.readouterr().out


@pytest.fixture
def room(monkeypatch, tmp_path: Path) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(cli, "RUNS_DIR", tmp_path / ".tine_runs")
    monkeypatch.chdir(tmp_path)
    run = Run(id="schema_run", model_info="mock-model", user_prompt="p")
    run.add_step(StepKind.done, {"text": "done"})
    run.status = RunStatus.completed
    run.save(tmp_path / "run.tine")
    shutil.copytree(GOLDEN, tmp_path / "repo")
    vectors = json.loads(REPORT_VECTORS.read_text("utf-8"))["cases"]
    signed = next(case["report"] for case in vectors if case["id"].endswith("ed25519"))
    (tmp_path / "report.json").write_text(json.dumps(signed), encoding="utf-8")
    (tmp_path / "purge.key").write_text(
        "ab" * 32, encoding="utf-8"
    )  # 0.46: tine repo storage purge
    (tmp_path / "lengths.json").write_bytes(b'{"lengths": []}\n')  # 0.60: canary-check
    (tmp_path / "monitor.json").write_bytes(json.dumps(SPEC).encode("utf-8"))  # 0.63
    (tmp_path / "runs.jsonl").write_bytes(record_online(trajectories(20)))
    (tmp_path / "exp.json").write_bytes(json.dumps(EXPERIMENT).encode("utf-8"))  # 0.67
    suite = {
        "name": "s",
        "version": "1",
        "scoring": "binary",
        "tasks": [{"id": "t", "minutes": "5"}],
    }
    (tmp_path / "suite.json").write_bytes(json.dumps(suite).encode("utf-8"))  # 0.73
    item = {"id": "q", "input": "1", "expected": "1", "output": "1", "run": "run:x"}  # 0.47
    (tmp_path / "repo" / "d.jsonl").write_text(json.dumps(item) + "\n", encoding="utf-8")
    (tmp_path / "evals.toml").write_text(
        '[[eval]]\nname = "smoke"\ndataset = "d.jsonl"\nscorer = "exact"\n', encoding="utf-8"
    )
    if shutil.which("git"):  # 0.47: tine agent experts blames a committed tree
        for role in ("AUTHOR", "COMMITTER"):
            monkeypatch.setenv(f"GIT_{role}_NAME", "schema")
            monkeypatch.setenv(f"GIT_{role}_EMAIL", "schema@example.invalid")
        code = tmp_path / "code"
        code.mkdir()
        (code / "a.txt").write_text("one\n", encoding="utf-8")
        for argv in (("init", "-q"), ("add", "a.txt"), ("commit", "-q", "-m", "c")):
            subprocess.run(["git", "-c", "commit.gpgsign=false", *argv], cwd=code, check=True,
                           capture_output=True)  # fmt: skip
    return tmp_path


def _jsonschema_errors(document: object, name: str) -> list[str] | None:
    """The reference validator's verdict, or None when it is not installed."""
    try:
        import jsonschema
        from referencing import Registry, Resource
    except ImportError:
        return None
    registry = Registry().with_resources(
        (s["$id"], Resource.from_contents(s)) for s in _schemas.SCHEMAS.values()
    )
    validator = jsonschema.Draft202012Validator(_schemas.get(name), registry=registry)
    return [e.message for e in validator.iter_errors(document)]


PURGED = "blob:sha256:06447dcb58c2856bcf2e91ebde6c6dc8d308026b314421ba25eae9b39ce16446"
# 0.47: the golden repository's main tip, absent from its heads/experiment fork.
MAIN_TIP = "event:sha256:6dc1725e0e6fafee882214a92946453481af791810e4b8cc3cea6417d21cbe1f"
RUN0 = "run:sha256:be292c795e4d4c484dd65313e8556098ce724bdc7bae5722c6125c49c651db36"

EXPERIMENT = {  # 0.67: an experiment manifest draft with no result rows
    "convention": "opentine.experiment-manifest/1", "experiment": "e", "hypothesis": "h",
    "code_digest": "sha256:" + "0" * 64, "container_digest": None,
    "model": {"id": "m", "version": "1"}, "sampling": {"temperature": 0}, "seeds": [1],
    "data": [], "compute": {"usd": None, "gpu_hours": None, "tokens": None},
    "results": [], "conclusion": "c", "created_at": "2026-11-20T10:00:00Z",
}  # fmt: skip

# The --json invocations the web reads; each is (argv, expected command or tag).
INSPECT = Path(__file__).resolve().parent / "fixtures" / "inspect"  # 0.64
BOM_VARIANT = variant_id({"code_tree": "sha256:" + "1" * 64})  # 0.78
DRIVEN = (
    (("show", "run.tine", "--json"), "tine-cli-show-1"),
    (("verify", "run.tine", "--json"), "tine-cli-verify-1"),
    (("verify", "run.tine", "--offline", "--json"), "tine-verify-report-2"),
    (("cost", "run.tine", "--json"), "tine-cli-cost-1"),
    (("ls", "--json"), "tine-cli-runs-1"),
    (("search", "mock", "--json"), "tine-cli-runs-1"),
    (("blame", "x.py", "--json"), "tine-blame-1"),
    (("repo", "show", "heads/main", "--repo", "repo", "--json"), "tine-repo-show-1"),
    (("repo", "search", "--repo", "repo", "--json"), "tine-search-results-1"),
    (("repo", "log", "heads/main", "--repo", "repo", "--json"), "tine-cli-envelope-1"),
    (("pricing", "list", "--json"), "tine-cli-envelope-1"),
    (("schema", "list", "--json"), "tine-cli-envelope-1"),
    (("help", "--json"), "tine-help-1"),
    (("help", "no-such-command", "--json"), "tine-cli-envelope-1"),
    (("schema", "show", "tine-run-1", "--json"), "tine-cli-envelope-1"),
    (("schema", "show", "no-such", "--json"), "tine-cli-envelope-1"),
    (("show", "no-such-run", "--json"), "tine-cli-envelope-1"),
    (("bisect", "--help-not-a-flag", "--json"), None),
    (("doctor", "--repo", "repo", "--json"), "tine-cli-doctor-1"),
    (("redact", "check", "--repo", "repo", "--json"), "tine-cli-redact-check-1"),
    (("redact", "verify", "report.json", "--json"), "tine-cli-redact-verify-1"),
    (("redact", "rules", "--json"), "tine-redaction-rules-1"),
    (
        (
            "open",
            "run:sha256:" + "a" * 64,
            "--web-url",
            "https://w.invalid",
            "--tenant",
            "acme",
            "--json",
        ),
        "tine-cli-open-1",
    ),  # fmt: skip
    (("redact", "check", "--repo", "repo", "--run", "no-such", "--json"), "tine-cli-envelope-1"),
    (
        (
            "repo",
            "storage",
            "purge",
            PURGED,
            "--reason",
            "erasure",
            "--key-file",
            "purge.key",
            "--repo",
            "repo",
            "--json",
        ),
        "tine-cli-purge-1",
    ),
    (("repo", "storage", "purge", "--list", "--repo", "repo", "--json"), "tine-cli-purge-list-1"),
    (("repo", "storage", "purge", "verify", "--repo", "repo", "--json"), "tine-cli-purge-verify-1"),
    (
        ("hook", "resume", "--agent", "codex", "--session", "s1", "--message", "go", "--dry-run"),
        "tine-cli-hook-resume-1",
    ),
    (
        (
            "project",
            "init",
            "demo",
            "--tenant",
            "acme",
            "--forge",
            "github",
            "--url",
            "https://github.com/example/app.git",
            "--ed25519-key-file",
            "purge.key",
            "--repo",
            "repo",
            "--json",
        ),
        "tine-cli-project-1",
    ),  # fmt: skip
    (("merge", "heads/experiment", "heads/main", "--repo", "repo", "--json"), "tine-cli-merge-1"),
    (
        ("pick", "heads/experiment", MAIN_TIP, "--repo", "repo", "--json"),
        "tine-cli-pick-1",
    ),
    (
        ("merge-queue", "init", "q", "--target", "heads/main", "--repo", "repo", "--json"),
        "tine-cli-merge-queue-1",
    ),
    (
        (
            "merge-queue",
            "approve",
            RUN0,
            "--target",
            "heads/main",
            "--approver",
            "alice",
            "--ed25519-key-file",
            "purge.key",
            "--json",
        ),
        "tine-cli-merge-queue-1",
    ),
    (
        (
            "review",
            "create",
            "demo",
            "--title",
            "Demo",
            "--gate",
            "ship",
            "--ed25519-key-file",
            "purge.key",
            "--repo",
            "repo",
            "--json",
        ),
        "tine-cli-review-1",
    ),  # fmt: skip
    (
        (
            "prompt",
            "push",
            "review",
            "--template",
            "Review {{diff}}",
            "--key",
            "purge.key",
            "--repo",
            "repo",
            "--json",
        ),
        "tine-cli-prompt-1",
    ),
    (
        (
            "memory",
            "add",
            "testing",
            "Use the venv python",
            "--key",
            "purge.key",
            "--repo",
            "repo",
            "--json",
        ),
        "tine-cli-memory-1",
    ),
    (
        ("eval", "ci", "--config", "evals.toml", "--key", "purge.key", "--repo", "repo", "--json"),
        "tine-cli-eval-ci-1",
    ),
    (
        ("eval", "compare", "ea", "eb", "--ci", "permutation", "--resamples", "100", "--json"),
        "tine-cli-eval-compare-1",
    ),  # fmt: skip
    (
        (
            "promote",
            "run:sha256:" + "b" * 64,
            "--baseline",
            "prod",
            "--approve",
            "--key",
            "purge.key",
            "--out",
            "approval.json",
            "--json",
        ),
        "tine-cli-promote-1",
    ),  # fmt: skip
    (("plugins", "list", "--json"), "tine-cli-plugins-1"),
    (("agent", "experts", "code", "--json"), "tine-experts-1"),
    (
        ("forge", "publish", "--forge", "gitlab", "--forge-repo-id", "4321", "--code", "code")
        + ("--repo", "repo", "--dry-run", "--json"),
        "tine-cli-forge-1",
    ),
    (("code-graph", "--repo", "repo", "--json"), "tine-graph-1"),  # 0.48
    (("safety", "compliance", "list", "--json"), "tine-cli-compliance-list-1"),  # 0.48
    (("alert", "list", "--repo", "repo", "--json"), "tine-cli-alert-1"),  # 0.49
    (("gc", "--sweep-expired", "--state", "remote", "--json"), "tine-cli-gc-1"),  # 0.52
    (
        ("safety", "compliance", "check", "run.tine", "--profile", "eu-ai-act", "--json"),
        "tine-cli-compliance-check-1",
    ),  # fmt: skip
    (
        ("safety", "audit-kit", "build", "run.tine", "--out", "kit", "--json"),
        "tine-cli-audit-kit-build-1",
    ),
    (("safety", "audit-kit", "verify", "kit", "--json"), "tine-cli-audit-kit-verify-1"),  # 0.49
    (
        ("share", "publish", "zenodo", "heads/main", "--creator", "Doe, Jane", "--repo", "repo")
        + ("--dry-run", "--json"),
        "tine-cli-publish-1",
    ),  # 0.49
    (
        ("trust", "bundle", "create", "--key", "purge.key", "--name", "example.com/trust")
        + ("--serial", "1", "--pin", "ab" * 32, "--out", "bundle.note", "--json"),
        "tine-cli-trust-bundle-1",
    ),  # 0.51
    (
        ("serve", "token", "mint", "--root", "remote", "--tenant", "acme", "--ref", "heads/ci/")
        + ("--access", "write", "--ttl", "1h", "--json"),
        "tine-cli-serve-token-1",
    ),  # 0.52
    (("serve", "token", "list", "--root", "remote", "--json"), "tine-cli-serve-token-1"),
    (("key", "lint", "--repo", "repo", "--json"), "tine-cli-keys-lint-1"),  # 0.58
    (("loop", "status", "opt", "--repo", "repo", "--json"), "tine-cli-loop-1"),  # 0.58
    (("safety", "monitor", "stops", "--repo", "repo", "--json"), "tine-cli-monitor-1"),  # 0.63
    (("safety", "oversight", "queue", "--repo", "repo", "--json"), "tine-cli-oversight-1"),  # 0.64
    (("budget", "status", "loop:opt", "--repo", "repo", "--json"), "tine-cli-budget-1"),  # 0.69
    (("study", "trends", "--repo", "repo", "--json"), "tine-cli-trends-1"),  # 0.72
    (("ingest", "verify", "rl", "--repo", "repo", "--json"), "tine-cli-ingest-1"),  # 0.77
    (
        ("safety", "containment", "check", "heads/main", "--repo", "repo", "--json"),
        "tine-cli-containment-1",
    ),
    (
        ("safety", "containment", "violations", "heads/main", "--repo", "repo", "--json"),
        "tine-cli-containment-1",
    ),  # 0.97
    (("custody", "check", "ckpt", "--repo", "repo", "--json"), "tine-cli-custody-weights-1"),
    (("safety", "organism", "status", "--repo", "repo", "--json"), "tine-cli-organism-1"),  # 0.72
    (("safety", "interp", "list", "--repo", "repo", "--json"), "tine-cli-interp-1"),  # 0.83
    (
        ("trust", "provenance", "verify", "a.png", "--repo", "repo", "--json"),
        "tine-cli-provenance-1",
    ),
    (("transcripts", "flags", "--repo", "repo", "--json"), "tine-cli-transcripts-1"),  # 0.74
    (("eval", "auditor", "check", "--repo", "repo", "--json"), "tine-cli-auditor-1"),  # 0.65
    (("study", "sabotage", "report", "--repo", "repo", "--json"), "tine-cli-sabotage-1"),  # 0.68
    (("study", "uplift", "suite", "suite.json", "--json"), "tine-cli-uplift-1"),  # 0.73
    (("policy", "list", "--json"), "tine-cli-policy-1"),  # 0.75 (release 0.74.0)
    (("query", "SELECT oid FROM runs", "--repo", "repo", "--json"), "tine-cli-query-1"),  # 0.65
    (("query", "index", "--repo", "repo", "--json"), "tine-cli-query-1"),  # 0.65
    (("transcripts", "index", "--repo", "repo", "--json"), "tine-cli-transcripts-1"),  # 0.74
    (("dataset", "versions", "--repo", "repo", "--json"), "tine-cli-dataset-curate-1"),  # 0.75
    (
        (
            "dataset",
            "withdraw",
            "main",
            "--key",
            "purge.key",
            "--reason",
            "privacy",
            "--repo",
            "repo",
            "--json",
        ),
        "tine-cli-dataset-contrib-1",
    ),  # 0.78
    (
        (
            "trust",
            "keyless",
            "verify",
            "b.json",
            "--fulcio-root",
            "f.pem",
            "--rekor-key",
            "r.pem",
            "--json",
        ),
        "tine-cli-keyless-1",
    ),  # 0.74
    (("export", "oms", "sign", "m", "--key", "oms.key", "--json"), "tine-cli-oms-1"),  # 0.95
    (
        ("export", "oms", "verify", "b.json", "--model", "m", "--fulcio-root", "f.pem")
        + ("--rekor-key", "r.pem", "--cert-oidc-issuer", "https://i.test")
        + ("--cert-identity", "a@b.test", "--json"),
        "tine-cli-oms-1",
    ),
    (
        ("study", "experiment", "sign", "exp.json", "--key", "purge.key", "--json"),
        "tine-cli-experiment-1",
    ),
    (("study", "experiment", "check", "exp.json", "--json"), "tine-cli-experiment-1"),  # 0.67
    (("study", "elicit", "report", "--repo", "repo", "--json"), "tine-cli-elicit-1"),  # 0.68
    (("merge-history", "snapshot", "--repo", "repo", "--json"), "tine-cli-merge-history-1"),
    (
        ("study", "reproduce", "exp.json", "--sample", "1", "--key", "purge.key", "--json"),
        "tine-cli-reproduce-1",
    ),  # fmt: skip
    (("safety", "oversight", "policy", "--repo", "repo", "--json"), "tine-cli-oversight-1"),  # 0.64
    (("eval", "lint", "sc.py", "--json"), "tine-cli-eval-lint-1"),  # 0.85
    (
        (
            "eval",
            "plan",
            "repo/d.jsonl",
            "--key",
            "purge.key",
            "--out",
            "p.json",
            "--secret-out",
            "p.secret",
            "--max-candidates",
            "3",
            "--json",
        ),
        "tine-cli-eval-plan-1",
    ),  # 0.86 fmt: skip
    (
        (
            "eval",
            "reveal",
            "pl.json",
            "--secret",
            "pl.secret",
            "--key",
            "purge.key",
            "--out",
            "pl.reveal",
            "--json",
        ),
        "tine-cli-eval-reveal-1",
    ),  # 0.86 fmt: skip
    (
        ("eval", "rescore", "es", "--dataset", "repo/d.jsonl", "--key", "purge.key", "--json"),
        "tine-cli-eval-rescore-1",
    ),  # 0.85
    (
        (
            "safety",
            "oversight",
            "fatigue",
            "--repo",
            "repo",
            "--at",
            "2026-12-03T10:00:00Z",
            "--json",
        ),
        "tine-cli-oversight-1",
    ),  # 0.64
    (("lineage", "graph", "--repo", "repo", "--format", "json"), "tine-cli-lineage-1"),  # 0.59
    (("lineage", "archive", "--repo", "repo", "--json"), "tine-cli-lineage-1"),  # 0.59
    (("lineage", "index", "--repo", "repo", "--rebuild", "--json"), "tine-cli-lineage-1"),
    (("lineage", "diff", "repo", "repo", "--json"), "tine-cli-lineage-diff-1"),  # 0.88
    (("lineage", "diff", "repo", "--tree", "--json"), "tine-cli-lineage-diff-1"),  # 0.88
    (
        ("loop", "stop", "opt", "--ed25519-key-file", "purge.key", "--repo", "repo", "--json"),
        "tine-cli-loop-1",
    ),  # 0.58
    (
        ("lineage", "record", "--run", "run:sha256:" + "a" * 64, "--key", "purge.key")
        + ("--code-tree", "sha256:" + "1" * 64, "--repo", "repo", "--json"),
        "tine-cli-lineage-1",
    ),  # 0.59
    (("lineage", "check", "sha256:" + "e" * 64, "--repo", "repo", "--json"), "tine-cli-lineage-1"),
    (
        ("lineage", "resume-check", EVOLVE_FIXTURE, "--from", "dgm")
        + ("--run", "run:sha256:" + "a" * 64, "--repo", "repo", "--json"),
        "tine-cli-lineage-1",
    ),  # 0.98
    (
        ("safety", "integrity", "check", "run:sha256:" + "a" * 64, "--repo", "repo", "--json"),
        "tine-cli-integrity-1",
    ),  # 0.60
    (
        ("dataset", "seal", "repo/d.jsonl", "--out", "held", "--name", "h", "--max-unseals")
        + ("1", "--max-items", "1", "--key", "purge.key", "--seal-key", "seal.key")
        + ("--repo", "repo", "--json"),
        "tine-cli-holdout-1",
    ),  # 0.60: refused (no pinned dataset role), still a schema'd output
    (
        ("dataset", "canary-add", "tine-canary 0123456789ab", "--entropy-bits", "48")
        + ("--key", "purge.key", "--repo", "repo", "--json"),
        "tine-cli-canary-1",
    ),  # 0.60
    (("safety", "integrity", "scan", "--repo", "repo", "--json"), "tine-cli-integrity-1"),
    (("dataset", "canary-list", "--repo", "repo", "--json"), "tine-cli-canary-1"),
    # 0.60: an unsigned lengths file is refused (canary.unsigned); test_061 validates the success.
    (
        ("dataset", "canary-check", "lengths.json", "--repo", "repo", "--json"),
        "tine-cli-envelope-1",
    ),
    (
        ("dataset", "canary-sign", "lengths.json", "--run", "run-score", "--key", "purge.key")
        + ("--out", "signed.json", "--repo", "repo", "--json"),
        "tine-cli-canary-1",
    ),  # 0.60
    (
        ("dataset", "contamination", "repo/d.jsonl", "--against", "repo/d.jsonl", "--json"),
        "tine-cli-canary-1",
    ),
    (
        ("safety", "monitor", "backtest", "monitor.json", "--runs", "runs.jsonl", "--json"),
        "tine-cli-monitor-1",
    ),
    (
        ("safety", "monitor", "collusion", "monitor.json", "--runs", "runs.jsonl", "--json"),
        "tine-cli-monitor-1",
    ),
    (
        ("eval", "inspect", "import", (INSPECT / "gsm8k.json").as_posix(), "--repo", "repo")
        + ("--key", "purge.key", "--evals", "ev", "--json"),
        "tine-cli-inspect-1",
    ),  # 0.64
    (
        ("eval", "inspect", "verify", (INSPECT / "boolq.json").as_posix(), "--json"),
        "tine-cli-inspect-1",
    ),
    (
        ("bom", "export", BOM_VARIANT, "--format", "cyclonedx", "--repo", "repo")
        + ("--out", "bom.json", "--json"),
        "tine-cli-bom-1",
    ),  # 0.78: exports the root variant the pre-step records
    (("agent", "scaffold", "--root", ".", "--json"), "tine-cli-scaffold-1"),  # 0.88
    (("agent", "scaffold-diff", "sa.json", "sa.json", "--json"), "tine-cli-scaffold-1"),
    (("eval", "judge", "injection", "repo/d.jsonl", "--json"), "tine-cli-judge-1"),  # 0.89
    (
        (
            "eval",
            "judge",
            "agreement",
            "--queue",
            "q",
            "--repo",
            "lq",
            "--resamples",
            "20",
            "--json",
        ),
        "tine-cli-judge-1",
    ),
    (
        ("eval", "label", "next", "q", "--repo", "lq", "--reviewer", _R1, "--json"),
        "tine-cli-label-1",
    ),
    (
        ("stop", "init", "--channel", "ch", "--fleet", "f", "--repo", "repo", "--json"),
        "tine-cli-stop-1",
    ),  # 0.91
    (("stop", "status", "--run", "r", "--repo", "repo", "--json"), "tine-cli-stop-1"),
    (("stop", "compliance", "--repo", "repo", "--json"), "tine-cli-stop-1"),
    (
        (
            "stop",
            "continue",
            "--channel",
            "ch",
            "--fleet",
            "f",
            "--run",
            "r",
            "--key",
            "purge.key",
            "--repo",
            "repo",
            "--json",
        ),
        "tine-cli-stop-1",
    ),
    (
        (
            "stop",
            "issue",
            "--channel",
            "ch",
            "--fleet",
            "f",
            "--key",
            "purge.key",
            "--repo",
            "repo",
            "--json",
        ),
        "tine-cli-stop-1",
    ),
    (("safety", "tripwire", "list", "--repo", "repo", "--json"), "tine-cli-tripwire-1"),  # 0.91
    (
        ("dataset", "status", "repo/d.jsonl", "--repo", "repo", "--json"),
        "tine-cli-dataset-lineage-1",
    ),
    (("dataset", "awareness-series", "--repo", "repo", "--json"), "tine-cli-dataset-awareness-1"),
    (("issue", "list", "--repo", "repo", "--json"), "tine-cli-issue-1"),  # 0.94
    (("incident", "rules", "--json"), "tine-cli-incident-1"),  # 0.96
    (("incident", "list", "--repo", "repo", "--json"), "tine-cli-incident-1"),  # 0.96
    (
        ("safety", "compliance", "sample", "verify", "s.json", "--repo", "repo", "--json"),
        "tine-cli-report-sample-1",
    ),  # 0.96: an empty document, refused with its problems
    (("export", "upstream", "--list", "--repo", "repo", "--json"), "tine-cli-exports-1"),  # 0.95
    (("feedback", "list", "--repo", "repo", "--json"), "tine-cli-feedback-1"),  # 0.94
    (("ingest", "rule", "list", "--repo", "repo", "--json"), "tine-cli-ingest-rule-1"),  # 0.94
    (
        ("dataset", "verify-sft", "repo/d.jsonl", "--sft", "repo/d.jsonl", "--json"),
        "tine-cli-dataset-sft-1",
    ),  # 0.94  # fmt: skip
    (
        ("safety", "tripwire", "check", "--now-ms", "0", "--repo", "repo", "--json"),
        "tine-cli-tripwire-1",
    ),
    (("safety", "case", "list", "--repo", "repo", "--json"), "tine-cli-case-1"),  # 0.96
    (("safety", "threshold", "list", "--repo", "repo", "--json"), "tine-cli-threshold-1"),  # 0.96
    (("hub", "records", "--repo", "repo", "--json"), "tine-cli-hub-1"),  # 0.99
    (
        ("lineage", "resume-check", "--from", "gepa", GEPA_RUN, "--run", GOLDEN_RUN)
        + ("--repo", "repo", "--json"),
        "tine-cli-lineage-import-1",
    ),  # 0.98  # fmt: skip
    (
        ("lineage", "import", "--from", "gepa", GEPA_RUN, "--run", GOLDEN_RUN)
        + ("--key", "purge.key", "--repo", "repo", "--json"),
        "tine-cli-lineage-import-1",
    ),  # 0.98  # fmt: skip
    (
        ("lineage", "checkpoint", "--from", "gepa", GEPA_RUN, "--run", GOLDEN_RUN)
        + ("--key", "purge.key", "--repo", "repo", "--json"),
        "tine-cli-lineage-import-1",
    ),  # 0.98  # fmt: skip
    (
        ("replay", "mixed-src.tine", "--serve-recorded", "model,tool:prices", "--live")
        + (f"code:{MIXED_CODE}", "--save", "mixed.tine", "--json"),
        "tine-cli-replay-mixed-1",
    ),  # 0.97  # fmt: skip
    (
        ("replay", "mixed.tine", "--check-mixed", "mixed-src.tine", "--json"),
        "tine-cli-replay-check-mixed-1",
    ),  # 0.97  # fmt: skip
    (
        ("custody", "approvals", "--operation", "copy", "--digest", "sha256:" + "a" * 64)
        + ("--requester", "sha256:" + "b" * 64, "--repo", "repo", "--json"),
        "tine-cli-custody-quorum-1",
    ),
    (("feed", "show", "--repo", "repo", "--json"), "tine-cli-feed-1"),  # 0.99
    (("feed", "status", "--repo", "repo", "--json"), "tine-cli-feed-ops-1"),  # 0.99
    (
        ("feed", "subscribe", "feed.json", "--witnesses", "0", "--repo", "repo", "--json"),
        "tine-cli-feed-ops-1",
    ),  # 0.99
    (
        ("trust", "witness", "feed", "feed.json", "--key", "purge.key", "--name", "example.com/w")
        + ("--tier", "attested", "--state", "wstate", "--repo", "repo", "--json"),
        "tine-cli-feed-ops-1",
    ),  # 0.99
    (("hub", "verdicts", "--repo", "repo", "--json"), "tine-cli-hub-verdicts-1"),  # 0.99.10
    (("hub", "export", "--format", "eee", "--repo", "repo", "--json"), "tine-cli-hub-verdicts-1"),
    (("init", "fresh", "--json"), "tine-cli-init-1"),  # 0.99.12: off the fallback wrapper
    (("clone", "https://tine.example/r", "cloned", "--json"), "tine-cli-clone-1"),
    (
        ("record", "--save", "rec.tine", "--json", "--", sys.executable, "-c", "pass"),
        "tine-cli-record-1",
    ),  # fmt: skip
    (("fork", "run.tine", "--from-step", "0", "--save", "fork.tine", "--json"), "tine-cli-fork-1"),
    (("resume", "resumable.tine", "--json"), "tine-cli-resume-1"),
    (("reset", "heads/copy", "heads/main", "--repo", "repo", "--json"), "tine-cli-reset-1"),
    (
        ("remote", "--repo", "repo", "add", "o", "https://tine.example/r", "--json"),
        "tine-cli-remote-1",
    ),  # fmt: skip
)


DRIVEN_MIXED = next(a for a, e in DRIVEN if e == "tine-cli-replay-mixed-1")


@pytest.mark.parametrize(("argv", "expected"), DRIVEN, ids=[" ".join(a) for a, _ in DRIVEN])
def test_every_driven_json_output_validates(monkeypatch, capsys, room, argv, expected):
    if (argv[0] == "forge" or argv[:2] == ("agent", "experts")) and shutil.which("git") is None:
        pytest.skip("tine agent experts blames with git")
    if argv[:3] == ("safety", "audit-kit", "verify"):  # 0.49: verify needs a kit to check
        _tine(
            monkeypatch,
            capsys,
            "safety",
            "audit-kit",
            "build",
            "run.tine",
            "--out",
            "kit",
            "--json",
        )
    if argv[:2] == ("study", "reproduce"):  # 0.67: reproduce reads a signed manifest
        _tine(monkeypatch, capsys, "study", "experiment", "sign", "exp.json", "--key", "purge.key")
    if argv[:2] == ("eval", "compare"):  # 0.58: two eval folders to compare
        for side in ("ea", "eb"):
            _tine(monkeypatch, capsys, "eval", "run", "repo/d.jsonl", "--scorer", "exact",
                  "--key", "purge.key", "--out", side, "--json")  # fmt: skip
    if argv[:2] == ("eval", "reveal"):  # 0.86: a plan to reveal
        _tine(monkeypatch, capsys, "eval", "plan", "repo/d.jsonl", "--key", "purge.key",
              "--out", "pl.json", "--secret-out", "pl.secret", "--max-candidates", "2")  # fmt: skip
    if argv[:2] in (("eval", "lint"), ("eval", "rescore")):  # 0.85: an isolated scorer
        (room / "sc.py").write_bytes(b"def score(output, item):\n    return output == '1'\n")
        if argv[1] == "rescore":
            run = ("eval", "run", "repo/d.jsonl", "--scorer", "python:sc.py:score", "--isolate")
            _tine(monkeypatch, capsys, *run, "--key", "purge.key", "--out", "es")
    if argv[:2] == ("agent", "scaffold-diff"):  # 0.88: a manifest to compare
        _code, out = _tine(monkeypatch, capsys, "agent", "scaffold", "--json")
        (room / "sa.json").write_bytes(out.encode("utf-8"))
    if argv[:2] == ("eval", "label") or argv[:3] == (
        "eval",
        "judge",
        "agreement",
    ):  # 0.89: a pinned queue
        from tests.label_helpers import pin, queue

        (room / "lq").mkdir()
        pin(room / "lq")
        queue(room / "lq")
    if argv[0] == "bom":  # 0.78: a lineage node to export
        _tine(monkeypatch, capsys, "lineage", "record", "--run", "run:sha256:" + "a" * 64,
              "--key", "purge.key", "--code-tree", "sha256:" + "1" * 64, "--repo", "repo",
              "--at", "2026-11-01T12:00:00Z", "--json")  # fmt: skip
    if argv[:2] == ("dataset", "withdraw"):  # 0.75: a pinned contributor annotated its run
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from opentine.commands.dataset_contrib import _resolve
        from opentine.repo import Repo
        from tests.dataset_contrib_helpers import annotate, pin_contributor

        monkeypatch.setenv("XDG_CONFIG_HOME", str(room / "xdg-config"))
        monkeypatch.delenv("OPENTINE_TRUST_OWNER", raising=False)
        monkeypatch.delenv("OPENTINE_TRUST_BUNDLE", raising=False)
        repo = Repo.open(room / "repo")
        key = Ed25519PrivateKey.from_private_bytes(b"\xab" * 32)
        annotate(repo, _resolve(repo, "main")[1], key)
        pin_contributor(repo, key)
    if argv[0] == "stop" and argv[1] != "init":  # 0.91: a channel, a policy, a pinned stopper
        from tests.key_roles_helpers import pin_roles
        from tests.promote_helpers import fingerprint

        _tine(monkeypatch, capsys, "stop", "init", "--channel", "ch", "--fleet", "f", "--repo",
              "repo")  # fmt: skip
        roles = f'version = 1\n[roles]\nstopper = ["{fingerprint("ab" * 32)}"]\n'
        (room / "repo" / ".tine" / "key-roles.toml").write_bytes(roles.encode("utf-8"))
        pin_roles(room / "repo" / ".tine")
        capsys.readouterr()
    if argv[:2] == ("export", "oms"):  # 0.95: a model, a P-256 key and trust material
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        from tests._sigstore_fakes import FakeFulcio, FakeLog

        (room / "m").mkdir()
        (room / "m" / "w.bin").write_bytes(b"w")
        pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())  # fmt: skip
        (room / "oms.key").write_bytes(pem)
        (room / "f.pem").write_bytes(FakeFulcio().roots_pem())
        (room / "r.pem").write_bytes(FakeLog().public_pem())
        (room / "b.json").write_bytes(b"{}\n")
    if argv[:3] == ("trust", "keyless", "verify"):  # 0.74: trust material, a bundle with no cert
        from tests._sigstore_fakes import FakeFulcio, FakeLog

        (room / "f.pem").write_bytes(FakeFulcio().roots_pem())
        (room / "r.pem").write_bytes(FakeLog().public_pem())
        (room / "b.json").write_bytes(b"{}\n")
    if argv[0] == "replay" and argv[1].startswith("mixed"):  # 0.97: a recorded incident
        from tests.mixed_replay_helpers import incident

        incident(room / "mixed-src.tine")
        if argv[1] == "mixed.tine":
            _tine(monkeypatch, capsys, *DRIVEN_MIXED[:-1])
    if argv[:3] == ("safety", "compliance", "sample"):  # 0.96: a document to recompute
        (room / "s.json").write_bytes(b"{}\n")
    if argv[0] == "feed" or argv[:3] == ("trust", "witness", "feed"):  # 0.99: a published feed
        from tests.feed_helpers import published

        published(room / "repo", room / "feed.json")
    if argv[0] == "clone":  # 0.99.12: no network; the clone's own tests cover the wire
        from opentine import repo_cli
        from opentine.repo import Repo as _Repo

        monkeypatch.setattr(repo_cli, "clone", lambda remote, path, **_: _Repo.init(path))
    if argv[0] == "resume":  # 0.99.12: a run whose manifest allows resuming
        resumable = Run.load(room / "run.tine")
        resumable.manifest.update({"kind": "opentine-native", "resume": True})
        resumable.save(room / "resumable.tine")
    _code, out = _tine(monkeypatch, capsys, *argv)
    if expected is None:  # a usage error prints no JSON object at all
        assert not out.strip().startswith("{") or "error" in json.loads(out)
        return
    document = json.loads(out)
    assert _schemas.detect(document) == expected
    assert _schemas.validate_output(document) == []
    reference = _jsonschema_errors(document, expected)
    assert reference in (None, []), reference


# Frozen schemas no command emits since 0.99.16 removed the only argv that printed
# them (docs/DEPRECATION.md §5.3); the files stay published, byte for byte.
ORPHANED = {"tine-cli-feed-hub-1"}  # `tine feed hub|report|export`


def test_every_command_schema_is_driven():
    driven = {expected for _argv, expected in DRIVEN} | DRIVEN_FILES
    assert set(_schemas.COMMAND_SCHEMAS.values()) - ORPHANED <= driven
    assert ORPHANED.isdisjoint(driven)


def test_an_orphaned_schema_still_validates_documents_already_written(monkeypatch, capsys, room):
    """A tine-cli-feed-hub/1 document written before 0.99.16 still validates."""
    _code, out = _tine(monkeypatch, capsys, "hub", "verdicts", "--repo", "repo", "--json")
    new = json.loads(out)
    new.pop("refused", None)
    old = {**new, "command": "feed hub", "schema": "tine-cli-feed-hub/1"}
    assert _schemas.validate(old, "tine-cli-feed-hub-1")[1] == []


def test_every_schema_is_well_formed_and_in_the_subset():
    for name, schema in _schemas.SCHEMAS.items():
        assert schema["$id"].endswith(f"/{name}.schema.json"), name
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert _jsonschema.check_schema(schema) == [], name
    try:
        import jsonschema
    except ImportError:
        return
    for schema in _schemas.SCHEMAS.values():
        jsonschema.Draft202012Validator.check_schema(schema)


def test_docs_schemas_are_the_rendered_definitions():
    folder = ROOT / "docs" / "schemas"
    if not folder.is_dir():  # pragma: no cover - installed distribution
        pytest.skip("docs/ is not part of an installed distribution")
    published = {p.name for p in folder.glob("*.schema.json")}
    assert published == {f"{n}.schema.json" for n in _schemas.SCHEMAS}
    for name, schema in _schemas.SCHEMAS.items():
        text = (folder / f"{name}.schema.json").read_text(encoding="utf-8")
        assert text == _schemas.render(schema), f"run scripts/gen_schemas.py ({name})"


def test_schema_show_prints_the_published_bytes(monkeypatch, capsys, room):
    code, out = _tine(monkeypatch, capsys, "schema", "show", "tine-verify-report/2")
    assert code == 0 and out == _schemas.render(_schemas.get("tine-verify-report-2"))
    code, _ = _tine(monkeypatch, capsys, "schema", "show", "no-such")
    assert code == 3  # not found
    code, out = _tine(monkeypatch, capsys, "schema", "show", "tine-run-1", "--json")
    payload = json.loads(out)
    assert code == 0 and payload["definition"] == _schemas.get("tine-run-1")
    assert _schemas.validate_output(payload) == []
    code, _ = _tine(monkeypatch, capsys, "schema", "validate", "missing.json")
    assert code == 3


def test_schema_validate_detects_accepts_and_refuses(monkeypatch, capsys, room):
    _tine(monkeypatch, capsys, "verify", "run.tine", "--offline", "--json")
    good = json.loads(_tine(monkeypatch, capsys, "verify", "run.tine", "--offline", "--json")[1])
    (room / "good.json").write_text(json.dumps(good), encoding="utf-8")
    (room / "bad.json").write_text(json.dumps({**good, "verdict": "maybe"}), encoding="utf-8")
    code, out = _tine(monkeypatch, capsys, "schema", "validate", "good.json", "--json")
    payload = json.loads(out)
    assert code == 0 and payload["ok"] and payload["schema_name"] == "tine-verify-report-2"
    code, out = _tine(monkeypatch, capsys, "schema", "validate", "bad.json", "--json")
    assert code == 4 and not json.loads(out)["ok"]
    assert any("/verdict" in e for e in json.loads(out)["errors"])
    code, _ = _tine(monkeypatch, capsys, "schema", "validate", "run.tine", "--schema", "tine-run-1")
    assert code == 4  # a .tine file is not a run summary object


def test_signed_documents_validate(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from opentine import _cost_export, _delegation

    key = Ed25519PrivateKey.generate()
    run = Run(id="r", model_info="m", user_prompt="p")
    run.add_step(StepKind.done, {"text": "done"})
    statement = _cost_export.sign_statement(_cost_export.statement(run), key, signer="t")
    assert _schemas.validate(statement) == ("tine-cost-statement-1", [])
    subject = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    cert = _delegation.issue(
        key, subject, agents=["*"], actions=["write"], max_depth=1,
        not_before="2026-01-01T00:00:00Z", not_after="2027-01-01T00:00:00Z",
    )  # fmt: skip
    assert _schemas.validate(cert) == ("opentine-delegation-1", [])
    assert _schemas.validate({**cert, "extra": 1})[1]  # the certificate format is closed
    fleet = {"scheme": "opentine-fleet/1", "fleet_id": "f", "member": "m", "role": "worker",
             "parent": ""}  # fmt: skip
    assert _schemas.validate(fleet) == ("opentine-fleet-1", [])


def test_tlog_receipt_and_checkpoint_validate(tmp_path):
    from opentine.repository import _tlog_note, _tlog_receipt

    root = tmp_path / "log"
    for i in range(3):
        _tlog_note.append(root, "example.com/log", lambda _e, i=i: f"entry {i}".encode())
    receipt = json.loads(json.dumps(_tlog_receipt.make(root, "example.com/log", 1)))
    assert _schemas.validate(receipt) == ("opentine-tlog-receipt-1", [])
    assert _schemas.validate("not a note", "opentine-tlog-checkpoint-1")[1]


def test_line_attribution_record_validates():
    record = {"schema": "opentine-line-attribution/1", "lines_added": 2, "lines_attributed": 1,
              "files": [{"path": "a.py", "ranges": [{
                  "start_line": 1, "end_line": 1, "content_hash": "sha256:00", "run": "r",
                  "step": "s", "seq": 0, "tool": "write", "model": "m"}]}]}  # fmt: skip
    assert _schemas.validate(record) == ("opentine-line-attribution-1", [])
    del record["files"][0]["ranges"][0]["content_hash"]
    assert _schemas.validate(record)[1]


def test_eval_verdict_draft_names_the_coordinated_fields():
    schema = _schemas.get("tine-eval-verdict/1")
    assert {"run", "item", "scorer", "score", "pass"} <= set(schema["required"])
    verdict = {
        "schema": "tine-eval-verdict/1",
        "run": "run:sha256:" + "a" * 64,
        "item": "i1",
        "scorer": {"name": "exact", "kind": "deterministic"},
        "score": 1.0,
        "pass": True,
    }
    assert _schemas.validate(verdict) == ("tine-eval-verdict-1", [])
    assert _schemas.validate({**verdict, "pass": "yes"})[1]


def test_help_json_lists_every_command_and_flag(monkeypatch, capsys, room):
    _code, out = _tine(monkeypatch, capsys, "help", "--json")
    tree = json.loads(out)
    names = {c["name"] for c in tree["commands"]}
    assert (set(cli.FILE_COMMANDS) | set(cli.REPO_COMMANDS)) - INTERNAL <= names
    assert INTERNAL.isdisjoint(names)  # removed in 0.99.16: internal rewrite targets only
    verify = next(c for c in tree["commands"] if c["name"] == "verify")
    assert not verify["advanced"] and any("--offline" in f["flags"] for f in verify["flags"])
    schema = next(c for c in tree["commands"] if c["name"] == "schema")
    assert {s["name"] for s in schema["subcommands"]} == {"list", "show", "validate"}
    _code, out = _tine(monkeypatch, capsys, "help", "schema", "--json")
    assert [c["name"] for c in json.loads(out)["commands"]] == ["schema"]


def test_validator_core_keywords():
    schema = {"type": "object", "required": ["a"], "additionalProperties": False,
              "properties": {"a": {"type": "integer", "minimum": 1}, "b": {"oneOf": [
                  {"type": "string", "pattern": "^x"}, {"type": "null"}]}}}  # fmt: skip
    assert _jsonschema.validate(schema, {"a": 1, "b": "xy"}) == []
    assert _jsonschema.validate(schema, {"a": True})  # a bool is not an integer
    assert _jsonschema.validate(schema, {"a": 0, "c": 1})
    assert _jsonschema.validate(schema, {"a": 2, "b": "y"})
    assert _jsonschema.check_schema({"if": {}}) == ["#: unsupported keyword 'if'"]


def test_help_json_publishes_no_machine_specific_or_env_defaults(monkeypatch, capsys, room):
    monkeypatch.setenv("TINE_SIGNING_KEY", "heads/main-secret-token")
    _code, out = _tine(monkeypatch, capsys, "help", "--json")
    assert str(Path.home()) not in out and str(ROOT) not in out
    assert str(room) not in out and "secret-token" not in out


def test_an_unpublished_tag_is_held_to_the_envelope_not_another_shape():
    document = {"schema": "tine-verify-future/9", "command": "verify", "anything": 1}
    assert _schemas.detect(document) == "tine-cli-envelope-1"
    assert _schemas.validate_output(document) == []


def test_offline_dataset_report_validates(monkeypatch, capsys, room):
    (room / "runs").mkdir()
    shutil.copy(room / "run.tine", room / "runs" / "a.tine")
    _code, out = _tine(monkeypatch, capsys, "verify", "runs", "--offline", "--json")
    document = json.loads(out)
    assert _schemas.detect(document) == "tine-verify-dataset-1"
    assert _schemas.validate_output(document) == []
