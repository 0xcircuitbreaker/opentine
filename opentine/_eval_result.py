"""The result of an eval, bound to the outputs it scored and the runs they came from.

The eval id covers the dataset, the scorer, the time and the signer, not what was
scored: the outputs of two runs scored in one second share it. The *result id* adds
the outputs, each with its run, and the verdicts::

    "sha256:" + sha256("opentine.eval-result.v1:" + JCS({eval, dataset, verdicts_sha256,
        outputs: [{item, run, output: "sha256:<JCS of the output>"}, ...]}))

``result.json`` in the eval folder is an attestation signed by the eval key over the
eval id, claim ``opentine.eval-result/1``: those fields, ``result``, the digest of
``coverage.json`` (which says what is an epoch or a cluster of what) and ``runs`` with how
each run's outputs were checked (:mod:`opentine._eval_origin`). ``tine eval verify``
recomputes it from the verdicts. It has no outputs, so it cannot tell whether an output
digest is right, and a folder stripped of every trace of its result looks like an old one.

In a repository, every scored run it holds also gets an attestation on the run, claim
``opentine.eval-run-result/1``, so the result is found from the run
(``Repo.attestations_for``, the ``eval_results`` table of ``tine query``).
``experimental`` there says whether the run was an experiment when it was scored
(:mod:`opentine._experimental`).
"""

from __future__ import annotations

import hashlib
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

from opentine import _eval_coverage as cov
from opentine import _eval_origin as origin
from opentine import _json_shallow
from opentine.kernel import canonical_json

RESULT = "opentine.eval-result/1"
RUN_RESULT = "opentine.eval-run-result/1"
DOMAIN = b"opentine.eval-result.v1:"
FILE = "result.json"
BOUND = ("eval", "dataset", "verdicts_sha256", "outputs")
SHARED = ("result", "eval", "dataset", "scorer", "scorer_version", "threshold",
          "verdicts_sha256", "created_at")  # fmt: skip
MISSING = "advisory:eval.result-missing"
UNCHECKED = "advisory:eval.run-unchecked"
NOT_STORED = "advisory:eval.result-not-stored"


def result_id(claim: dict[str, Any]) -> str:
    fields = canonical_json({name: claim[name] for name in BOUND})
    return "sha256:" + hashlib.sha256(DOMAIN + fields).hexdigest()


def open_store(path: Path | str) -> Any:
    """The repository at *path*, or ``None``: an eval needs none."""
    from opentine.repo import Repo

    try:
        return Repo.open(Path(path))
    except (OSError, ValueError, LookupError):
        return None


def _name_in_summary(path: Path, result: str) -> None:
    from opentine._canon import atomic_write_text

    stored = {**_json_shallow.loads(path.read_text("utf-8")), "result": result}
    text = json.dumps(stored, indent=2, sort_keys=True) + "\n"
    atomic_write_text(path, text, newline="\n")


class Scored:
    """What an eval is about to score, checked against its runs before anything is signed."""

    def __init__(self, repo: Any, items: list[dict[str, Any]], outputs: dict[str, Any] | None,
                 *, epochs: int = 1, default_run: str | None = None,
                 lenient: bool = False, **_: Any) -> None:  # fmt: skip
        plan = cov.expand(items, outputs, epochs, default_run, lenient)
        self.repo = repo
        self.rows = [(vid, row["run"], row["output"]) for vid, _item, row in plan if row]
        self.runs = origin.check(repo, self.rows)

    def record(self, folder: Path, key: Any, summary: dict[str, Any]) -> dict[str, Any]:
        """Write ``result.json``, attest each stored run; the summary with both named."""
        from opentine._canon import atomic_write_text
        from opentine._eval_plan import _sign
        from opentine._eval_run import SUMMARY, read_verdicts

        verdicts = read_verdicts(folder)
        scored = {row["item"] for row in verdicts}
        claim: dict[str, Any] = {name: summary[name] for name in SHARED if name != "result"}
        claim["outputs"] = [
            {"item": vid, "run": run,
             "output": "sha256:" + hashlib.sha256(canonical_json(output)).hexdigest()}
            for vid, run, output in self.rows if vid in scored]  # fmt: skip
        coverage = (Path(folder) / cov.FILE).read_bytes()
        claim["coverage_sha256"] = hashlib.sha256(coverage).hexdigest()
        claim["runs"] = [{"name": name, **row} for name, row in sorted(self.runs.items())]
        claim = {"schema": RESULT, "result": result_id(claim), **claim}
        document = _sign(key, claim, summary["eval"], summary["created_at"])
        text = json.dumps(document, indent=2, sort_keys=True) + "\n"
        atomic_write_text(Path(folder) / FILE, text, newline="\n")
        _name_in_summary(Path(folder) / SUMMARY, claim["result"])
        attested, advisories = self._attest(key, claim, verdicts)
        return {**summary, "result": claim["result"], "runs": claim["runs"],
                "attestations": attested, "advisories": self._unchecked() + advisories}  # fmt: skip

    def _unchecked(self) -> list[dict[str, str]]:
        names = [name for name, row in sorted(self.runs.items()) if row["unchecked"]]
        if not names:
            return []
        count = sum(self.runs[name]["unchecked"] for name in names)
        shown = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if names[3:] else "")
        why = f"{count} output(s) not checked: --repo does not hold {shown}"
        return [{"code": UNCHECKED, "detail": why}]

    def _attest(
        self, key: Any, claim: dict[str, Any], verdicts: list[dict[str, Any]]
    ) -> tuple[list[str], list[dict[str, str]]]:
        from opentine._experimental import History, standing

        made: list[str] = []
        held: dict[str, list[str]] = {}
        for name, row in self.runs.items():
            if not row["unchecked"]:
                held.setdefault(row["run"], []).append(name)
        try:
            history = History(self.repo) if held else None
            for run, names in held.items():
                rows = [v for v in verdicts if v["run"] in names]
                if not rows:
                    continue
                total = sum((Decimal(v["score"]) for v in rows), Decimal(0))
                body = {"schema": RUN_RESULT, **{name: claim[name] for name in SHARED}, "run": run,
                        "items": len(rows), "passed": sum(v["passed"] for v in rows),
                        "mean_score": f"{total / len(rows):.6f}",
                        **{k: sum(self.runs[n][k] for n in names) for k in origin.FOUND},
                        "experimental": standing(self.repo, run, history).experimental}  # fmt: skip
                made.append(self.repo.attest(run, body, signer=claim_signer(key), key=key,
                                             algorithm="ed25519",
                                             signed_at=claim["created_at"]))  # fmt: skip
        except (OSError, ValueError) as exc:  # a read-only checkout still gets its folder
            return made, [{"code": NOT_STORED, "detail": str(exc)}]
        return made, []


def claim_signer(key: Any) -> str:
    from opentine._signing_keys import load_ed25519_private
    from opentine._signing_pins import key_fingerprint

    return key_fingerprint(load_ed25519_private(key).public_key().public_bytes_raw())


def load_claim(folder: Path) -> dict[str, Any] | None:
    """The claim of a folder's ``result.json``, which ``verify_eval`` checks; or ``None``."""
    try:
        claim = _json_shallow.loads((Path(folder) / FILE).read_text("utf-8"))["claim"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None
    return claim if isinstance(claim, dict) else None


def missing(folder: Path) -> list[dict[str, str]]:
    """The advisory for an eval folder that says nothing about what was scored."""
    if load_claim(folder) is not None or not Path(folder).is_dir():
        return []
    why = "no result.json: nothing here says which outputs were scored, or checks them"
    return [{"code": MISSING, "detail": why}]


def check_folder(folder: Path, rows: list[Any]) -> list[dict[str, Any]]:
    """The failures of an eval folder's ``result.json``; none for a folder written without one."""
    from opentine._eval_run import SUMMARY, VERDICTS

    path = Path(folder) / FILE
    if not path.is_file():
        try:
            named = _json_shallow.loads((Path(folder) / SUMMARY).read_text("utf-8")).get("result")
        except (OSError, ValueError, AttributeError):
            named = None
        why = "result.json is missing" if named else None
    else:
        why = _wrong(path, hashlib.sha256((Path(folder) / VERDICTS).read_bytes()).hexdigest(),
                     [r for r in rows if isinstance(r, dict)])  # fmt: skip
    row = {"line": 0, "item": None, "reason": "eval.summary-mismatch", "detail": why}
    return [row] if why else []


def _wrong(path: Path, verdicts_sha256: str, rows: list[dict[str, Any]]) -> str | None:
    from opentine._eval_plan import load
    from opentine.promotion.pins import _who

    try:
        doc = load(path)
        claim = doc["claim"]
        if claim["schema"] != RESULT or result_id(claim) != claim["result"]:
            return "result.json does not name its own result id"
        scored = [(row["item"], row["run"]) for row in claim["outputs"]]
        signer = _who(doc)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return "result.json is malformed"
    if signer is None or {signer} != {r.get("signer") for r in rows}:
        return "result.json is not signed by the key that signed the verdicts"
    if claim["verdicts_sha256"] != verdicts_sha256 or doc["target_id"] != claim["eval"]:
        return "result.json is the result of other verdicts"
    if {claim["eval"]} != {r.get("eval") for r in rows}:
        return "result.json is the result of another eval"
    try:
        coverage = hashlib.sha256((path.parent / cov.FILE).read_bytes()).hexdigest()
    except OSError:
        return "coverage.json is missing"
    if claim.get("coverage_sha256") != coverage:
        return "coverage.json is not the one the result was signed with"
    if sorted(scored) != sorted((r.get("item"), r.get("run")) for r in rows):
        return "result.json names other items or runs than the verdicts"
    return None


__all__ = ["FILE", "MISSING", "NOT_STORED", "RESULT", "RUN_RESULT", "UNCHECKED", "Scored",
           "check_folder", "load_claim", "missing", "open_store", "result_id"]  # fmt: skip
