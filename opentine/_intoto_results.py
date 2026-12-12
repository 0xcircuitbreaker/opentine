"""in-toto test-result and simple verification result exports (0.95; docs/EXPORTS.md).

``tine exports test-result EVAL_DIR`` turns a recorded eval into a signed
``https://in-toto.io/attestation/test-result/v0.1`` statement. Each dataset
item is a test: ``passedTests`` lists only items whose verdict verifies *and*
passed; an item that failed, and any verdict line that does not verify (as
``line:N``), is in ``failedTests``. ``result`` is ``PASSED`` only when every
verdict verifies and passes and there is at least one; otherwise ``FAILED``.
A forged or edited verdict therefore never reads as a pass, and neither does
one whose signer is not a pinned eval signer or is an optimizer key
(``untrusted:ITEM``): with no pinned eval signers nothing passes.

``tine exports svr DECISION`` turns a signed ``opentine.promotion-decision/1``
into a ``https://in-toto.io/attestation/svr/v0.1`` statement about the
candidate. The decision must verify under the key its ``signer`` names and
record a promotion (a revert is ``svr.not-promoted``) by a key that is not a
pinned optimizer key (``svr.decision-untrusted``). Its ``properties`` name
the label, and an eval given with ``--eval`` adds ``opentine.eval-passed:ID``
only when the decision cites exactly that eval (its verdicts digest) and every
verdict in it verifies and passes; a cited eval that does not is still listed
under ``opentine.eval-cited:ID``, never as passed. ``timeVerified`` is the
decision's own signing time, so the statement is recomputable.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from opentine import _json_shallow
from opentine._export_dsse import ExportError
from opentine._slsa_provenance import _digest_of, _verdict_deps, builder_id
from opentine.intoto import STATEMENT_TYPE

TEST_RESULT = "https://in-toto.io/attestation/test-result/v0.1"
SVR = "https://in-toto.io/attestation/svr/v0.1"


def _subject(name: str) -> dict[str, Any] | None:
    digest = _digest_of(name)
    return {"name": name, "digest": {"sha256": digest}} if digest else None


def _trusted(signer: str, trust: dict | None) -> bool:
    """A verdict counts only under a pinned eval signer that is not an optimizer key."""
    if trust is None:
        return False
    return signer in trust["eval_signers"] and signer not in trust["optimizer"]


def outcome(folder: Path, trust: dict | None = None) -> dict[str, Any]:
    """``{eval, verdicts_sha256, passed, failed, rows, all_passed}`` of an eval folder.

    A line passes only when its verdict verifies, its ``eval`` id is the one its
    pinned fields give, its item is not repeated, and its signer is a pinned eval
    signer (*trust*, :func:`opentine._lineage_trust.load_trust`) that is not an
    optimizer key. With no pinned eval signers (``trust is None``) nothing passes.
    """
    from opentine import _eval_verdict as ev
    from opentine._eval_run import PINNED, VERDICTS, eval_id

    raw = (folder / VERDICTS).read_bytes() if folder.is_dir() else Path(folder).read_bytes()
    passed, failed, good, evals, seen = [], [], [], set(), set()
    for number, line in enumerate(raw.decode("utf-8", "replace").split("\n"), 1):
        if not line.strip():
            continue
        try:
            row = _json_shallow.loads(line, object_pairs_hook=_json_shallow.unique_pairs)
            ev.verify(row)
            if row["eval"] != eval_id({name: row[name] for name in PINNED}):
                raise ValueError("eval id mismatch")
        except (ValueError, TypeError, AttributeError, KeyError):
            failed.append(f"line:{number}")
            continue
        item = str(row["item"])
        if item in seen:
            failed.append(f"line:{number}")
            continue
        seen.add(item)
        good.append(row)
        evals.add(row["eval"])
        if not _trusted(row["signer"], trust):
            failed.append(f"untrusted:{item}")
        else:
            (passed if row["passed"] is True else failed).append(item)
    ident = next(iter(evals)) if len(evals) == 1 else None
    if len(evals) > 1:
        failed.append("eval:mixed")
    return {"eval": ident, "verdicts_sha256": hashlib.sha256(raw).hexdigest(),
            "passed": sorted(set(passed)), "failed": sorted(set(failed)), "rows": good,
            "all_passed": bool(good) and not failed}  # fmt: skip


def test_result(folder: str | Path, fpr: str, trust: dict | None = None) -> dict[str, Any]:
    found = outcome(Path(folder), trust)
    if found["eval"] is None:
        raise ExportError("test-result.no-eval", "no single verifying eval in the folder")
    subjects = [_subject(found["eval"])]
    subjects += [s for r in sorted({row["run"] for row in found["rows"]}) if (s := _subject(r))]
    config = [
        {
            "uri": f"eval:{found['eval']}",
            "name": "eval",
            "digest": {"sha256": found["verdicts_sha256"]},
        },
        *_verdict_deps(found["rows"]),
    ]
    unique = {json.dumps(c, sort_keys=True): c for c in config}
    return {"_type": STATEMENT_TYPE, "subject": subjects, "predicateType": TEST_RESULT,
            "predicate": {"result": "PASSED" if found["all_passed"] else "FAILED",
                          "configuration": [unique[k] for k in sorted(unique)],
                          "url": builder_id(fpr), "passedTests": found["passed"],
                          "warnedTests": [], "failedTests": found["failed"]}}  # fmt: skip


def _decision(path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    from opentine._lineage import loads, signed
    from opentine.promotion.checks import DECISION

    raw = Path(path).read_bytes()
    try:
        doc = loads(raw)
    except ValueError as exc:
        raise ExportError("svr.decision-invalid", f"decision is not JSON: {exc}") from exc
    claim = doc.get("claim") if isinstance(doc, dict) else None
    if not signed(doc) or not isinstance(claim, dict) or claim.get("schema") != DECISION:
        raise ExportError("svr.decision-invalid",
                          "not a promotion decision signed by its signer's key")  # fmt: skip
    if claim.get("action") != "promote":
        raise ExportError("svr.not-promoted", f"the decision is a {claim.get('action')}")
    return doc, claim


def svr(decision: str | Path, fpr: str, evals: list = (), trust: dict | None = None,
        optimizer: tuple = ()) -> dict[str, Any]:  # fmt: skip
    doc, claim = _decision(Path(decision))
    if doc.get("signer") in optimizer:
        raise ExportError("svr.decision-untrusted", "the decision is signed by an optimizer key")
    subject = _subject(str(claim.get("candidate")))
    if subject is None or claim.get("candidate") != doc.get("target_id"):
        raise ExportError("svr.decision-invalid", "the candidate is not a run:sha256: id")
    cited = {row.get("uri"): (row.get("digest") or {}).get("sha256")
             for row in claim.get("inputs") or [] if isinstance(row, dict)}  # fmt: skip
    props = {f"opentine.promoted:labels/{claim.get('label')}"}
    for folder in evals:
        found = outcome(Path(folder), trust)
        if found["eval"] is None or cited.get(f"eval:{found['eval']}") != found["verdicts_sha256"]:
            raise ExportError("svr.eval-mismatch",
                              f"{Path(folder).name} is not an eval the decision cites")  # fmt: skip
        state = "passed" if found["all_passed"] else "cited"
        props.add(f"opentine.eval-{state}:{found['eval']}")
    return {"_type": STATEMENT_TYPE, "subject": [subject], "predicateType": SVR,
            "predicate": {"verifier": {"id": builder_id(fpr)},
                          "timeVerified": doc["signature"].get("signed_at"),
                          "properties": sorted(props)}}  # fmt: skip


__all__ = ["SVR", "TEST_RESULT", "outcome", "svr", "test_result"]
