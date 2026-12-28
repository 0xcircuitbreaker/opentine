"""MCP registration for v3 search/inspect/fork/evaluate/attest/promote."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from opentine._usage_error import UsageError
from opentine.kernel import parse_oid
from opentine.mcp.bounds import MAX_MCP_CLAIM_BYTES as MAX_MCP_CLAIM_BYTES
from opentine.mcp.bounds import MAX_MCP_MODEL_CHARS as MAX_MCP_MODEL_CHARS
from opentine.mcp.bounds import MAX_MCP_OVERRIDE_BYTES as MAX_MCP_OVERRIDE_BYTES
from opentine.mcp.bounds import MAX_MCP_SCORE as MAX_MCP_SCORE
from opentine.mcp.bounds import _bounded_claim, _bounded_overrides, _bounded_scores
from opentine.mcp.confine import own_database
from opentine.mcp.errors import Refused
from opentine.mcp.identity import refuse_gate_claims, server_identity
from opentine.mcp.recall import register_recall
from opentine.mcp.safety import safe_errors, visible
from opentine.repo import Repo
from opentine.repository._refs import normalize_ref
from opentine.repository._search_index import index_path

#: The only namespace an MCP client may move. A fork's ref update is an
#: unconditional overwrite (it compare-and-swaps against the value it just read),
#: so any writable ref here is a ref a model can destroy — and the content a model
#: reads from this repository is itself untrusted, which makes "fork onto
#: heads/main" a one-step prompt-injection payload. Mainline (``heads/``), release
#: gates (``promotions/``), labels (``tags/``) and remote-tracking refs stay
#: operator-only; ``experiments/`` is where forked work belongs.
_MCP_WRITABLE_REF_NAMESPACE = "experiments/"


def _create_ref(repo: Repo, ref: str, run_id: str) -> None:
    """Point a new experiments/ ref at *run_id*; an existing ref is never moved.

    A fork used to compare-and-swap against the value it had just read, i.e.
    overwrite: a model could replace an operator's ``experiments/*`` work.
    """
    repo.update_ref(ref, run_id, expected_old=None)


def _writable_ref(ref: str) -> str:
    """Confine an MCP-supplied ref to the experiments namespace.

    The namespace test runs on the *canonical* name, not the caller's string, so
    the decision cannot disagree with the name that later reaches the filesystem.
    """
    normalized = normalize_ref(ref)
    if not normalized.startswith(_MCP_WRITABLE_REF_NAMESPACE):
        raise Refused(f"MCP may only write {_MCP_WRITABLE_REF_NAMESPACE}* refs", "protected-ref")
    return normalized


def register_repository_tools(
    mcp, repo_path: str = ".", *, allow_promotion: bool = False, identity: str | None = None
) -> None:
    """Register the v3 repository tools on an MCP server.

    ``allow_promotion`` is off by default. A promotion ref is a release gate, and
    the run content an MCP client reads is untrusted, so text recorded inside a
    run can ask the model to promote a run of the attacker's choosing. The
    compare-and-swap stops an existing promotion being clobbered, but creating a
    new one is still an operator decision rather than a model's. Attestations are
    written as ``identity`` (``opentine.mcp.identity.server_identity``).
    """
    repo = Repo.open(repo_path)
    server = server_identity(identity)
    mcp = safe_errors(mcp)

    @mcp.tool()
    def search_runs(
        query: str = "",
        successful_only: bool = True,
        min_score: float | None = None,
        model: str | None = None,
        limit: int = 20,
        signed_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Search successful v3 runs and evaluation scores.

        ``score_signed`` says whether a run's score came from a *signed*
        evaluation; ``signed_only`` ignores unsigned ones. Signed is not
        verified -- check it with ``tine repo verify`` and a trusted key.
        """
        own_database(repo.path, lambda: index_path(repo))
        return visible(
            [
                asdict(result)
                for result in repo.search(
                    query,
                    successful_only=successful_only,
                    min_score=min_score,
                    model=model,
                    limit=limit,
                    signed_only=signed_only,
                )
            ]
        )

    register_recall(mcp, repo, visible)  # 0.44: read-only, index-only (opentine.mcp.recall)

    @mcp.tool()
    def inspect_object(object_id: str, resolve_blobs: bool = True) -> dict[str, Any]:
        """Inspect a verified v3 object and optionally resolve its content blobs."""
        return visible(repo.inspect(object_id, resolve_blobs=resolve_blobs))

    @mcp.tool()
    def context_slice(event_id: str, depth: int = 8) -> list[dict[str, Any]]:
        """Retrieve only the causal ancestors needed for an event."""
        return visible([asdict(entry) for entry in repo.context_slice(event_id, depth=depth)])

    @mcp.tool()
    def semantic_diff(run_a: str, run_b: str) -> dict[str, Any]:
        """Compare cost, latency, tool path, content, and event identity."""
        return visible(asdict(repo.diff(run_a, run_b)))

    @mcp.tool()
    def fork_run_v3(
        run_id: str,
        from_event: str,
        ref: str,
        model: str | None = None,
        prompt: str | None = None,
        policy: dict[str, Any] | None = None,
    ) -> dict[str, str]:
        """Fork from the last good event with optional model, prompt, and policy overrides."""
        _bounded_overrides(model, prompt, policy)
        name = _writable_ref(ref)
        if repo.read_ref(name) is not None:
            raise Refused(f"{name} already exists; MCP forks only create new refs", "ref-exists")
        forked = repo.fork(
            run_id,
            from_event,
            overrides={"model": model, "policy": policy, "prompt": prompt},
        )
        _create_ref(repo, name, forked)
        return {"ref": ref, "run_id": forked}

    @mcp.tool()
    def resume_run_v3(run_id: str, ref: str) -> dict[str, str]:
        """Resume at a run's last verified tip by creating a running fork."""
        if parse_oid(run_id)[0] != "run":
            raise UsageError("resume requires a run id")
        payload = repo.get(run_id).payload()
        tips = payload.get("tips") or []
        if not tips:
            raise UsageError("cannot resume a run without an event tip")
        name = _writable_ref(ref)
        if repo.read_ref(name) is not None:
            raise Refused(f"{name} already exists; MCP resumes only create new refs", "ref-exists")
        resumed = repo.fork(run_id, tips[-1], overrides={"resume": True})
        _create_ref(repo, name, resumed)
        return {"ref": ref, "run_id": resumed}

    @mcp.tool()
    def evaluate_run(
        run_id: str,
        scores: dict[str, float],
        evaluator: str | None = None,
    ) -> dict[str, str]:
        """Attach evaluation scores (each within +/-1e6), written as the server's identity."""
        del evaluator  # ignored: a model cannot name who evaluated
        claim = {"kind": "evaluation", "scores": scores}
        _bounded_scores(claim)
        _bounded_claim(claim)
        attestation = repo.attest(run_id, claim, signer=server)
        return {"attestation_id": attestation}

    @mcp.tool()
    def attest_run(
        run_id: str,
        claim: dict[str, Any],
        signer: str | None = None,
    ) -> dict[str, str]:
        """Attach a claim (a JSON object, at most 64 KiB), written as the server's identity.

        Approval, promotion and admission claims are refused (``mcp.claim-refused``).
        """
        del signer  # ignored: a model cannot name who signed
        _bounded_claim(claim)
        refuse_gate_claims(claim)
        _bounded_scores(claim)  # an evaluation is an evaluation, whichever tool wrote it
        return {"attestation_id": repo.attest(run_id, claim, signer=server)}

    if allow_promotion:

        @mcp.tool()
        def promote_run(
            run_id: str,
            name: str,
            expected_old: str | None = None,
        ) -> dict[str, str]:
            """CAS-update a promotion ref after evaluation or approval."""
            repo.promote(run_id, name, expected_old=expected_old)
            return {"ref": f"promotions/{name}", "run_id": run_id}

    @mcp.resource("tine-object://{object_id}")
    def object_resource(object_id: str) -> dict[str, Any]:
        return visible(repo.inspect(object_id, resolve_blobs=True))
