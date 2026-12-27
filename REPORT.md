# Reproduction report: cross-party omission and tamper detection in draft-thaha-scitt-agent-execution-evidence-04

Date: 2026-12-27
Experimenter: Tokachi Kamimura, VeritasChain Standards Organization (VSO)
Code: `producer.py`, `verifier.py`, `run_repro.py` in this directory;
raw output in `repro-output.txt`; chain files in `samples/`.
Status: computation only, fully local. Nothing was sent or posted anywhere.
Runs are deterministic: two consecutive runs of `run_repro.py` produced
byte-identical output.

## Sources

- Draft: "Agent Execution Evidence: A SCITT Profile for Verifiable Records
  of AI Agent Runs", draft-thaha-scitt-agent-execution-evidence-04,
  Thaha & Shamsudeen, 13 December 2026, expires 16 June 2027.
  Read at https://ftp.sparcs.org/ietf/draft-thaha-scitt-agent-execution-evidence-04.html
  and confirmed against the IETF datatracker record for revision -04
  (https://datatracker.ietf.org/doc/draft-thaha-scitt-agent-execution-evidence/04/).
- VCP reproduction kit (for the correspondence section):
  https://github.com/veritaschain/vcp-reproduction-kit (README, read
  2026-12-27).

## What the draft proposes

- Every call an agent makes (model inference or tool call) is recorded as an
  **Execution Receipt** (Section 6.7): a CBOR map carrying, among other
  members, `seq`, `prev_hash`, `record_type`, `decision`, the policy-pack
  and configuration digests in force, `agent_id`, `principal`, request and
  response digests, and `ts`. Content is never recorded, only digests.
- Receipts form an **Evidence Chain** per credential (Section 6.7.1): the
  record-hash is SHA-256 over the receipt's canonical CBOR encoding;
  `seq` starts at 0 and increases by exactly one; `prev_hash` is the
  record-hash of the preceding receipt (32 zero octets at `seq` 0).
- Where a call is received, the **Serving Party** produces an `admission`
  receipt on its own chain (Section 6.7.2), recording what it checked and
  decided, including a `call_digest` it computes itself over the request it
  received. For HTTP, `call_digest` is SHA-256 over the deterministic CBOR
  encoding of `[method, request-target, content-digest]` (Section 6.7).
- The admission links to the caller's receipt by `caller_ref`
  {evidence_service, seq, record_hash} (Section 6.7.3). **Linked
  Verification** (Section 9.1) checks the pair: caller_ref resolution
  (`E_CALLER_REF`), `call_digest` equality (`E_CALL_MISMATCH`), service
  binding via `egress_host` against the Serving Party's declared `hosts`
  (`E_SERVING_HOST`), `principal_link`/`txn` equality
  (`E_PRINCIPAL_LINK`), and `actor_chain` consistency (`E_ACTOR_CHAIN`).
- The security claim under test (Section 11, "Omission"): "A call recorded
  by one party and not by the other is reported by Linked Verification when
  both chains are present; neither party can remove the other's record."
  The draft also states the limits: a PASS does not establish that the
  Harness recorded every call, and an unmatched caller receipt or admission
  is *reported, not failed* (Section 9.1).

## Experiment design

A simulated Calling Agent performs one Task with two HTTP calls to a
records service run by a different operator:

- Caller chain (7 receipts): `task_start`, `inference`, `tool_call`,
  `tool_result`, `tool_call`, `tool_result`, `task_end`. The two
  `tool_call` receipts carry `call_digest`, `egress_host`
  (`records.example.org`), `txn`, `principal_link` and `actor_chain`.
- Serving chain (2 receipts): one `admission` per call, each carrying a
  `caller_ref` to the caller's `tool_call`, its own independently computed
  `call_digest`, and an `admission_basis`.
- The Principal is a natural person, so each side stores only a peppered
  SHA-256 digest of the identifier, with *different* peppers: the two
  chains' `principal` values differ by design, and `principal_link`
  (SHA-256 of the access-token octets both sides hold) is the link.
- `verifier.py` is an independent verifier: it imports nothing from the
  producer, and re-implements the record-hash, the chain checks (draft
  Section 9 step 6: `E_CHAIN_GAP`, `E_CHAIN_HASH`) and Linked Verification
  checks 1-6 from the draft text.

Scope limits (what this reproduction does NOT implement, and therefore
does not confirm): COSE_Sign1 wrapping and TS registration/Receipts;
Execution Epoch Statements; the optional per-call `agent_sig`;
credential statements as signed objects (the Serving Party's `hosts` and
the Evidence Service identifiers are passed to the verifier as inputs,
modelling the credentials in a Bundle); Linked Verification checks 7-8
(assurance statement matching, downstream hops); Assurance, Revocation and
status checks; Sub-agents; multi-hop actor chains; the JSON form.
Receipts are modelled as individually registered, which the draft permits
(Section 6.7.4). The clock-skew allowance of Section 6.7.3 rule 2 is set
to 5000 ms as a local policy value; the draft leaves it to the Serving
Party's Policy Pack.

## Results

| Scenario | Setup | Result |
|---|---|---|
| S1 normal | Both chains complete, both calls linked | **PASS** — chain checks and all linked checks pass, no failures, no omission reports |
| S2a caller omission, re-chained | Caller removes the 2nd `tool_call` + its `tool_result` from its own chain and recomputes `seq`/`prev_hash` | Caller chain **verifies on its own**; Linked Verification **FAILs with `E_CALLER_REF`** (admission seq 1 names a caller receipt that is no longer present) |
| S2b serving omission | Serving chain lacks the 2nd admission | **PASS with an omission report**: caller `tool_call` seq 4 is reported as named by no admission — reported, not failed, exactly as Section 9.1 specifies |
| S2c naive omission | One receipt dropped, chain not repaired | **FAIL with `E_CHAIN_GAP`** at the chain check |
| S3a content tampering | `target` of caller seq 2 rewritten after the fact | **FAIL with `E_CHAIN_HASH`** (seq 3's `prev_hash` no longer matches); diagnostic shows the record-hash named in `caller_ref` also no longer matches |
| S3b call_digest tampering | `call_digest` of admission seq 1 rewritten | Both chains still verify individually; Linked Verification **FAILs with `E_CALL_MISMATCH`** |

All six outcomes matched the draft's specified behaviour. Re-running the
experiment reproduced the identical output.

## Observations

1. **A chain alone does not detect its own operator's rewrite.** In S2a
   the re-chained caller log is a perfectly valid Evidence Chain for a
   shorter history. Detection came only from the other party's record
   (the surviving admission's `caller_ref`). In a full deployment the
   draft has a second line of defence — epochs already registered with
   the TS cannot be re-sealed with different content (Sections 6.7.4, 7,
   and "Equivocation" in Section 11) — but that layer is the TS's, not
   the chain's. The draft's Section 11 framing is consistent with this;
   we state it plainly because it is easy to over-read "hash-chained"
   as self-sufficient.
2. **Omission reporting is asymmetric, by design.** Caller-side omission
   that the serving side recorded surfaces as a verification *failure*
   (`E_CALLER_REF`); serving-side omission surfaces only as a *report*
   attached to a PASS (S2b). A relying-party tool that collapses results
   to PASS/FAIL would silently hide serving-side omissions. Reports must
   be treated as first-class output.
3. **Error attribution depends on check order.** In S3a both
   `E_CHAIN_HASH` and an `E_CALLER_REF` mismatch were true; the draft's
   ordered steps (first failure terminates, Section 9) surface only the
   chain error. A verifier that wants the cross-party signal should
   collect all failures rather than stop at the first. This is an
   implementation-choice observation, not a defect in the draft text.
4. **`principal` must not be compared across parties.** With different
   peppers the two sides' `principal` values differ for the same person,
   and Linked Verification correctly never compares them — it compares
   `principal_link`. An implementer who compares `principal` equality
   will fail every cross-operator pair. The draft text is clear on this
   (Section 6.7.3 rule 3), but it is a likely interop trap; our producer
   models the differing-pepper case and S1 passes.
5. **Position matters for tamper detection.** Tampering with a non-final
   receipt is caught inside its own chain (S3a); tampering with the
   *last* receipt of a chain is invisible to that chain's checks and is
   caught only by the cross-party `call_digest` comparison (S3b).
   Neither mechanism alone covers all positions.
6. **The cross-party half of the profile appears to have no
   implementation yet — including the authors'.** The draft's
   implementation-status section lists as not implemented: "`admission`
   receipts, linking across calls and Linked Verification, with
   `call_digest`, `hosts` and the matching and service-binding checks",
   and notes that the one independent reproduction of the example Bundle
   (M. Sergeev, 3 December 2026) "does not exercise admission, Linked
   Verification or the proposed gateway fixture". This experiment
   exercises a minimal subset of exactly that half; to our knowledge it
   is the first run of these checks, but it is a first-party-style local
   experiment by an interested party, not an independent implementation
   of the full profile.
7. **Timing checks depend on out-of-band policy.** The skew allowance in
   Section 6.7.3 rule 2 is whatever the Serving Party's Policy Pack
   states; the profile fixes no value. Two verifiers with different
   policy packs can therefore disagree on the same evidence near the
   boundary. By design, but worth noting for interop expectations.

## Correspondence with VCP / LTEP

| Aspect | This draft (AEE) | VCP v1.2 / reproduction kit |
|---|---|---|
| Record chaining | Per-receipt `prev_hash` + record-hash over canonical CBOR (JSON form: JCS) | Hash-chained event records; the kit's SDK-independent verifier implements JCS (RFC 8785) canonicalization and recomputes hashes from the records alone |
| Independent verifier | Verifier needs only the chains plus credential inputs; named error codes | Kit ships a verifier written from the specification without the SDK source; 5,366 / 5,366 published test vectors matched |
| Anchoring | SCITT Transparency Service: statements sealed via Receipts / epoch roots (RFC 9162 Merkle Tree Hash over record-hashes) | External anchor proof required for a full VALID; verification is three-valued (VALID / INVALID / INDETERMINATE) and well-formed records are INDETERMINATE until anchored |
| Cross-party evidence | **Two chains, one per party, linked by `caller_ref` + `call_digest`, reconciled by Linked Verification** | Single-party log model: an Evidence Pack is verified on its own; there is no counterpart-chain reconciliation or caller-reference mechanism |
| Signatures | COSE_Sign1 statements; optional per-call `agent_sig` | Ed25519 signatures (LTEP-CA01 case: 8 signatures, 9 digest references verified) |

The structural lesson transfers directly: VCP's chain gives one operator's
log tamper-evidence; AEE's addition is a second, independently produced
chain at the point of receipt, plus a digest (`call_digest`) that both
sides compute over the same representation of the request. That is the
piece that turns "my log says so" into "our two logs agree, and a
disagreement is itself evidence". An LTEP profile that adopted the AEE
linking pattern would need the counterpart's chain (or its epoch roots)
as a verification input, which the current kit's verifier does not take.

## How to run

```sh
cd ~/workspace/scitt-agent-evidence-repro
.venv/bin/python run_repro.py   # writes samples/*.cbor, prints all scenarios
```

(`.venv` contains only `cbor2`; Python 3.12.3.)
