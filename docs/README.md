# Documentation index

Every page under `docs/` is listed here once. `tests/test_docs_links.py` fails
if a page is missing from this index or if a relative link or anchor in the
README or under `docs/` does not resolve.

## Start here

- [GETTING_STARTED.md](GETTING_STARTED.md): install to a promoted v3 run, one command at a time.
- [CONCEPTS.md](CONCEPTS.md): run graphs, digests, refs, verify, fork and diff.
- [CAPTURE.md](CAPTURE.md): capture an existing agent and export it back out.
- [API.md](API.md): the public Python surface.
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md): common install, provider and verification failures.

## CLI

- [COMMANDS.md](COMMANDS.md): common commands, grouped by task.
- [CLI.md](CLI.md): canonical and deprecated command spellings.
- [CLI-REFERENCE.md](CLI-REFERENCE.md): the generated reference for every command.

## Research loops

- [SELF-IMPROVING-LOOPS.md](SELF-IMPROVING-LOOPS.md): how promotion, lineage and integrity fit together for a loop.
- [REFERENCE-LOOP.md](REFERENCE-LOOP.md): the runnable reference loop in `examples/reference_loop`.
- [EVALS-PROMOTION.md](EVALS-PROMOTION.md): eval statistics and signed promotion.
- [EVAL-PLANS.md](EVAL-PLANS.md): eval plans and selection-adjusted promotion.
- [EXPERIMENTS.md](EXPERIMENTS.md): experiment manifests and reproduce.
- [LINEAGE.md](LINEAGE.md): self-modification lineage.
- [INTEGRITY.md](INTEGRITY.md): protected surfaces for the measuring stick.
- [HOLDOUTS.md](HOLDOUTS.md): sealed holdouts, canaries and exposure budgets.
- [SCORER-ISOLATION.md](SCORER-ISOLATION.md): scorer isolation and evaluator contracts.
- [JUDGES.md](JUDGES.md): judge assurance.
- [BUDGETS.md](BUDGETS.md): budgets and the spend ledger.
- [CONTAINMENT.md](CONTAINMENT.md): containment evidence.
- [OPTIMIZER-ADAPTERS.md](OPTIMIZER-ADAPTERS.md): optimizer adapters (experimental).
- [TRENDS.md](TRENDS.md): capability trends over lineage generations.
- [UPLIFT.md](UPLIFT.md): uplift records and capability trends.
- [SAFETY-CASES.md](SAFETY-CASES.md): safety cases, thresholds and continue decisions.
- [RL-CAPTURE.md](RL-CAPTURE.md): sealed segments and sampling audits at RL scale.

## Oversight and monitoring

- [MONITORS.md](MONITORS.md): monitor verdicts and the intervention log.
- [MONITOR_BACKTESTS.md](MONITOR_BACKTESTS.md): monitor backtests and collusion tests.
- [MONITOR-COLLUSION.md](MONITOR-COLLUSION.md): monitor collusion-testing protocols.
- [OVERSIGHT.md](OVERSIGHT.md): the oversight queue and k-of-n gates.
- [POLICY.md](POLICY.md): the policy engine.
- [TRIPWIRES.md](TRIPWIRES.md): tripwires.
- [STOP.md](STOP.md): fleet-wide fail-closed stop.
- [INCIDENTS.md](INCIDENTS.md): incident records and seeded report samples.
- [SABOTAGE.md](SABOTAGE.md): sabotage task records.
- [ELICITATION.md](ELICITATION.md): elicitation links and sandbagging analytics.
- [AUDIT_GAMES.md](AUDIT_GAMES.md): auditor runs, blind audit games and judge provenance.
- [MODEL_ORGANISMS.md](MODEL_ORGANISMS.md): model organisms.
- [INTERPRETABILITY.md](INTERPRETABILITY.md): interpretability custody and probe monitors.
- [CUSTODY.md](CUSTODY.md): checkpoint and weight custody.
- [TRANSCRIPTS.md](TRANSCRIPTS.md): transcript search at corpus scale.
- [TRANSCRIPT_FLAGS.md](TRANSCRIPT_FLAGS.md): transcript analysis and behaviour flags.
- [ISSUES.md](ISSUES.md): issues, feedback and disjoint evals.

## Data

- [DATASETS.md](DATASETS.md): curated dataset versions.
- [DATASET_CONTRIBUTORS.md](DATASET_CONTRIBUTORS.md): contributing runs to an open dataset.
- [DATA-LINEAGE.md](DATA-LINEAGE.md): dataset lineage and contradiction probes.
- [MEMORY.md](MEMORY.md): memory provenance and quarantine.
- [PROMPTS_AND_MEMORY.md](PROMPTS_AND_MEMORY.md): the prompt registry, team memory and push-triggered evals.
- [PII.md](PII.md): PII detection and hybrid search.
- [QUERY.md](QUERY.md): SQL over a derived index.

## Repository, remote and storage

- [REPOSITORY.md](REPOSITORY.md): the v3 repository and remote protocol.
- [MERGE.md](MERGE.md): merging run histories.
- [STORAGE.md](STORAGE.md): `tine serve` on immutable object storage.
- [EVENTS.md](EVENTS.md): watch, the SSE event stream and signed webhooks.
- [LIVE.md](LIVE.md): live tail.
- [INGEST.md](INGEST.md): batched streaming ingest.
- [PROJECTS.md](PROJECTS.md): project manifests and the code mirror formats.
- [REGION-PINS.md](REGION-PINS.md): region pins.
- [LEAVING.md](LEAVING.md): leaving the hosted service.

## Signing and provenance

- [SECURITY_MODEL.md](SECURITY_MODEL.md): trust, redaction, signing and remote security.
- [KEYLESS.md](KEYLESS.md): keyless signing for runs.
- [PROVENANCE.md](PROVENANCE.md): provenance for produced artifacts.
- [AIBOM.md](AIBOM.md): AI-BOM export.
- [SCAFFOLD.md](SCAFFOLD.md): scaffold manifests and MCP tool pins.

## Integrations

- [EXPORTS.md](EXPORTS.md): standard exports.
- [VENDOR_IO.md](VENDOR_IO.md): Langfuse, Arize Phoenix, Braintrust and LangSmith.
- [INSPECT.md](INSPECT.md): Inspect and METR interop.
- [CI.md](CI.md): CI integrations.
- [CI-RUNNERS.md](CI-RUNNERS.md): CI runners.
- [REVIEW-RUNNERS.md](REVIEW-RUNNERS.md): review runners.
- [FORGES.md](FORGES.md): forge integration.
- [PLUGINS.md](PLUGINS.md): plugins and `tine agent experts`.
- [FEED.md](FEED.md): the verified-results feed and hub.
- [HUB.md](HUB.md): hub listings and the federated index.
- [MODELS.md](MODELS.md): model providers and local runtimes.
- [PRICING.md](PRICING.md): pricing and usage accounting.

## Format and policy

- [SPEC.md](SPEC.md): the normative byte-level format specification.
- [conformance/README.md](conformance/README.md): conformance vectors for the specification.
- [TINE_FORMAT.md](TINE_FORMAT.md): format policy for v2 files and v3 repositories.
- [FREEZE.md](FREEZE.md): the format freeze.
- [DEPRECATION.md](DEPRECATION.md): the deprecation policy.
- [compliance/README.md](compliance/README.md): draft compliance profiles.
- [RELEASING.md](RELEASING.md): release process and verification.
- [ROADMAP.md](ROADMAP.md): the roadmap.
