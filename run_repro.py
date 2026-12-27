#!/usr/bin/env python3
"""Runs the reproduction scenarios against the independent verifier.

Scenarios (draft-thaha-scitt-agent-execution-evidence-04):
  S1  Normal: both chains complete and linked.
      Expected: chain checks pass, Linked Verification passes, no reports.
  S2a Omission by the caller, with re-chaining: the operator removes the
      second tool_call (and its tool_result) from its own chain and
      recomputes seq/prev_hash so its chain is internally consistent.
      Expected: the caller chain verifies on its own, but Linked
      Verification fails with E_CALLER_REF, because the Serving Party's
      admission names a receipt that is no longer there (Section 11:
      "neither party can remove the other's record").
  S2b Omission by the Serving Party: the second admission is missing.
      Expected: no verification failure, but the caller's second tool_call
      is REPORTED as named by no admission (Section 9.1: reported, not
      failed).
  S2c Naive omission: one receipt dropped without re-chaining.
      Expected: E_CHAIN_GAP at the chain check.
  S3a Tampering with a caller receipt's content (target rewritten).
      Expected: E_CHAIN_HASH (the next receipt's prev_hash no longer
      matches), and the record-hash named by caller_ref no longer matches
      either (shown as a diagnostic; the chain check fires first because
      the draft's verification steps are ordered).
  S3b Tampering with an admission's call_digest.
      Expected: both chains still verify individually (the tampered
      receipt is the last of its chain; nothing in-chain references its
      hash), but Linked Verification fails with E_CALL_MISMATCH.
"""

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cbor2

import producer
import verifier
from aee_common import ZERO32, record_hash, write_chain

SAMPLES = producer.SAMPLES
HOSTS = producer.SERVING_HOSTS
SERVING_ES = producer.SERVING_ES
CALLER_ES = producer.CALLER_ES


def load(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return cbor2.loads(f.read())


def run_case(title, caller_name, serving_name, expect):
    print(f"\n=== {title} ===")
    failures, reports = verifier.verify(
        os.path.join(SAMPLES, caller_name),
        os.path.join(SAMPLES, serving_name),
        HOSTS, SERVING_ES, CALLER_ES)
    for line in failures:
        print(f"  FAIL   {line}")
    for line in reports:
        print(f"  REPORT {line}")
    if not failures and not reports:
        print("  (no failures, no reports)")
    verdict = "FAIL" if failures else "PASS"
    print(f"  verifier verdict: {verdict}")
    print(f"  expected: {expect}")
    return failures, reports


def main():
    producer.main()
    honest_caller = load("honest-caller.cbor")
    honest_serving = load("honest-serving.cbor")

    # S1: normal case.
    run_case("S1 normal: complete linked chains",
             "honest-caller.cbor", "honest-serving.cbor",
             "PASS, no failures, no omission reports")

    # S2a: caller omits call #2 and re-chains its own log.
    kept = [r for i, r in enumerate(honest_caller) if i not in (4, 5)]
    rechained = []
    prev = ZERO32
    for i, r in enumerate(kept):
        r = copy.deepcopy(r)
        r[2] = i
        r[3] = prev
        prev = record_hash(r)
        rechained.append(r)
    write_chain(os.path.join(SAMPLES, "s2a-caller-rechained.cbor"), rechained)
    cf, _ = verifier.verify_chain("caller(rechained)", rechained), None
    print("\n=== S2a caller omission with re-chaining ===")
    print(f"  caller chain alone: {'FAIL ' + cf[0] if cf else 'verifies (internally consistent)'}")
    failures, reports = verifier.verify(
        os.path.join(SAMPLES, "s2a-caller-rechained.cbor"),
        os.path.join(SAMPLES, "honest-serving.cbor"),
        HOSTS, SERVING_ES, CALLER_ES)
    for line in failures:
        print(f"  FAIL   {line}")
    for line in reports:
        print(f"  REPORT {line}")
    print(f"  verifier verdict: {'FAIL' if failures else 'PASS'}")
    print("  expected: caller chain verifies alone; Linked Verification "
          "FAILs with E_CALLER_REF")

    # S2b: serving party omits the second admission.
    write_chain(os.path.join(SAMPLES, "s2b-serving-omitted.cbor"),
                honest_serving[:1])
    run_case("S2b serving-party omission: second admission missing",
             "honest-caller.cbor", "s2b-serving-omitted.cbor",
             "no failure; caller's tool_call seq 4 REPORTED as omitted "
             "(draft: reported, not failed)")

    # S2c: naive drop without re-chaining.
    dropped = [r for i, r in enumerate(honest_caller) if i != 4]
    write_chain(os.path.join(SAMPLES, "s2c-caller-dropped.cbor"), dropped)
    run_case("S2c naive omission: receipt dropped, chain not repaired",
             "s2c-caller-dropped.cbor", "honest-serving.cbor",
             "FAIL with E_CHAIN_GAP")

    # S3a: tamper with the first tool_call's target.
    tampered = copy.deepcopy(honest_caller)
    tampered[2][16] = "POST /v1/records/delete"
    write_chain(os.path.join(SAMPLES, "s3a-caller-tampered.cbor"), tampered)
    expected_hash = honest_serving[0][21][3]
    actual_hash = record_hash(tampered[2])
    print("\n=== S3a tampering: caller seq 2 target rewritten ===")
    print(f"  diagnostic: record-hash named in admission seq 0 caller_ref: "
          f"{expected_hash.hex()[:16]}...")
    print(f"  diagnostic: record-hash of the tampered caller seq 2:        "
          f"{actual_hash.hex()[:16]}... (differs)")
    failures, reports = verifier.verify(
        os.path.join(SAMPLES, "s3a-caller-tampered.cbor"),
        os.path.join(SAMPLES, "honest-serving.cbor"),
        HOSTS, SERVING_ES, CALLER_ES)
    for line in failures:
        print(f"  FAIL   {line}")
    print(f"  verifier verdict: {'FAIL' if failures else 'PASS'}")
    print("  expected: FAIL with E_CHAIN_HASH (chain check precedes the "
          "linked checks in the draft's ordered steps)")

    # S3b: tamper with the second admission's call_digest.
    tampered_s = copy.deepcopy(honest_serving)
    tampered_s[1][29] = bytes([tampered_s[1][29][0] ^ 0xFF]) + tampered_s[1][29][1:]
    write_chain(os.path.join(SAMPLES, "s3b-serving-tampered.cbor"), tampered_s)
    run_case("S3b tampering: admission seq 1 call_digest rewritten",
             "honest-caller.cbor", "s3b-serving-tampered.cbor",
             "both chains verify alone; Linked Verification FAILs with "
             "E_CALL_MISMATCH")


if __name__ == "__main__":
    main()
