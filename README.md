# scitt-agent-evidence-repro

Local reproduction experiment for draft-thaha-scitt-agent-execution-evidence-04
("Agent Execution Evidence: A SCITT Profile for Verifiable Records of AI Agent
Runs"): hash-chained Execution Receipts on the calling side, `admission`
receipts on the serving side, and Linked Verification between the two chains.

- `REPORT.md` — full report: draft summary, design, per-scenario results,
  observations, and the correspondence with VCP / LTEP.
- `repro-output.txt` — raw output of the run recorded for the report.
- `producer.py` — simulated Calling Agent + Serving Party; writes the honest
  chains to `samples/`.
- `verifier.py` — independent verifier (imports nothing from the producer);
  chain checks (`E_CHAIN_GAP` / `E_CHAIN_HASH`) and Linked Verification
  checks 1-6 (`E_CALLER_REF`, `E_CALL_MISMATCH`, `E_SERVING_HOST`,
  `E_PRINCIPAL_LINK`, `E_ACTOR_CHAIN`) plus omission reports.
- `run_repro.py` — builds the chains and runs scenarios S1, S2a, S2b, S2c,
  S3a, S3b.
- `aee_common.py` — encoding helpers used by the producer only.
- `samples/` — chain files (CBOR arrays of receipt maps) per scenario.

## Results

All six scenario outcomes matched the draft's specified behaviour
(see `REPORT.md` for the full report):

- S1 (normal): PASS — chain checks and all linked checks pass.
- S2a (caller omission, re-chained): the caller chain verifies on its own;
  Linked Verification FAILs with `E_CALLER_REF`.
- S2b (serving omission): PASS with an omission report — reported, not
  failed, as Section 9.1 specifies.
- S2c (naive omission): FAIL with `E_CHAIN_GAP`.
- S3a (content tampering): FAIL with `E_CHAIN_HASH`.
- S3b (`call_digest` tampering): Linked Verification FAILs with
  `E_CALL_MISMATCH`.

Run: `.venv/bin/python run_repro.py` (Python 3.12, dependency: cbor2).
Deterministic: repeated runs produce byte-identical output.

Computation only. Nothing was sent or posted anywhere.
