#!/usr/bin/env python3
"""Independent verifier for the Agent Execution Evidence reproduction.

Written from the text of draft-thaha-scitt-agent-execution-evidence-04 only.
It imports nothing from producer.py or aee_common.py: the record-hash,
call_digest and chain rules are re-implemented here from the draft, so a
producer bug cannot be mirrored by construction.

Implemented checks
------------------
Chain checks, per chain (Section 9 step 6 of the draft):
  - seq starts at 0 and increases by exactly one     -> E_CHAIN_GAP
  - prev_hash of seq 0 is 32 zero octets, and prev_hash of seq n equals the
    record-hash of seq n-1                           -> E_CHAIN_HASH
  - record-hash = SHA-256 over the canonical CBOR encoding of the receipt
    (Section 6.7.1); ts non-decreasing.

Linked Verification (Section 9.1), for each admission receipt whose
caller_ref names a receipt in the other chain:
  1. named receipt present, seq and record-hash match caller_ref
                                                       -> E_CALLER_REF
  2. call_digest present on both and equal             -> E_CALL_MISMATCH
  3. caller receipt's egress_host is among the Serving Party's declared
     hosts                                             -> E_SERVING_HOST
  4. named receipt is a tool_call with decision allow carrying call_digest,
     no other admission names it, and caller ts <= admission ts + skew
                                                       -> E_CALL_MISMATCH
  5. principal_link and txn present and equal          -> E_PRINCIPAL_LINK
  6. actor_chain equal on both; last entry equals the caller receipt's
     agent_id and the admission's caller_agent_id      -> E_ACTOR_CHAIN
  (Checks 7 and 8 of Section 9.1, on admission_basis/assurance statements
  and on downstream hops by a Serving Party that is itself an agent, are
  out of scope for this minimal reproduction.)

Per Section 9.1, a caller receipt for a call to another party that no
admission names -- and an admission whose caller_ref cannot be resolved
because the other party's records are absent -- are REPORTED, not failed.
This verifier therefore returns three kinds of outcome: failures (draft
error codes), omission reports, and PASS.
"""

import hashlib
import sys

import cbor2

ZERO32 = b"\x00" * 32
RT_TOOL_CALL = 4
RT_ADMISSION = 7
DEC_ALLOW = 1


def record_hash(receipt) -> bytes:
    return hashlib.sha256(cbor2.dumps(receipt, canonical=True)).digest()


def load_chain(path):
    with open(path, "rb") as f:
        return cbor2.loads(f.read())


def verify_chain(name, receipts):
    """Returns a list of failure strings (empty means the chain verifies)."""
    failures = []
    prev_hash = ZERO32
    prev_ts = None
    for i, r in enumerate(receipts):
        seq = r.get(2)
        if seq != i:
            failures.append(
                f"E_CHAIN_GAP: {name} position {i} carries seq {seq}")
            # Without the expected seq the rest of the chain cannot be
            # checked meaningfully; stop here, as the draft's ordered
            # verification terminates at the first failure.
            return failures
        if r.get(3) != prev_hash:
            failures.append(
                f"E_CHAIN_HASH: {name} seq {seq} prev_hash does not equal "
                f"the record-hash of seq {seq - 1}")
            return failures
        if prev_ts is not None and r.get(14) < prev_ts:
            failures.append(
                f"E_CHAIN_HASH: {name} seq {seq} ts decreases within the chain")
            return failures
        prev_ts = r.get(14)
        prev_hash = record_hash(r)
    return failures


def linked_verify(caller_receipts, serving_receipts, serving_hosts,
                  serving_es, caller_es, skew_ms=5000):
    """Returns (failures, reports)."""
    failures = []
    reports = []
    caller_by_seq = {r[2]: r for r in caller_receipts}
    named = {}  # caller seq -> admission seq that names it

    for adm in serving_receipts:
        if adm.get(4) != RT_ADMISSION:
            continue
        ref = adm.get(21)
        if ref is None:
            reports.append(
                f"admission seq {adm[2]} carries no caller_ref; nothing to link")
            continue
        # Check 1: the named receipt is present and matches.
        target = caller_by_seq.get(ref[2])
        if target is None or record_hash(target) != ref[3] or ref[1] != caller_es:
            failures.append(
                f"E_CALLER_REF: admission seq {adm[2]} names caller receipt "
                f"seq {ref[2]} via {ref[1]}, but no receipt with that seq and "
                f"record-hash is present in the caller's chain")
            continue
        named.setdefault(ref[2], []).append(adm[2])
        # Check 2: call_digest equal on both sides.
        if 29 not in adm or 29 not in target or adm[29] != target[29]:
            failures.append(
                f"E_CALL_MISMATCH: admission seq {adm[2]} and caller seq "
                f"{ref[2]} do not carry equal call_digest values")
            continue
        # Check 3: service binding.
        if target.get(17) not in serving_hosts:
            failures.append(
                f"E_SERVING_HOST: caller seq {ref[2]} names egress_host "
                f"{target.get(17)!r}, not among the Serving Party's hosts "
                f"{serving_hosts}")
            continue
        # Check 4: type/decision/uniqueness/timing.
        if (target.get(4) != RT_TOOL_CALL or target.get(6) != DEC_ALLOW
                or len(named[ref[2]]) > 1
                or target.get(14) > adm.get(14) + skew_ms):
            failures.append(
                f"E_CALL_MISMATCH: caller seq {ref[2]} is not an allow "
                f"tool_call uniquely named by this admission within the skew")
            continue
        # Check 5: principal_link and txn.
        if (24 not in adm or 24 not in target or adm[24] != target[24]
                or 25 not in adm or 25 not in target or adm[25] != target[25]):
            failures.append(
                f"E_PRINCIPAL_LINK: admission seq {adm[2]} and caller seq "
                f"{ref[2]} differ in principal_link or txn")
            continue
        # Check 6: actor_chain.
        ac_adm = adm.get(23)
        ac_cal = target.get(23)
        if (ac_adm != ac_cal or not ac_adm
                or ac_adm[-1] != target.get(9)
                or ac_adm[-1] != adm.get(20)):
            failures.append(
                f"E_ACTOR_CHAIN: admission seq {adm[2]} and caller seq "
                f"{ref[2]} differ in actor_chain, or its last entry is not "
                f"the caller")
            continue

    # Omission reports (Section 9.1: reported, not failed; Section 11:
    # "A call recorded by one party and not by the other is reported by
    # Linked Verification when both chains are present").
    for r in caller_receipts:
        if r.get(4) == RT_TOOL_CALL and 29 in r and r[2] not in named:
            reports.append(
                f"OMISSION: caller tool_call seq {r[2]} (call_digest "
                f"{r[29].hex()[:16]}...) is named by no admission receipt")
    return failures, reports


def verify(caller_path, serving_path, serving_hosts, serving_es, caller_es):
    caller = load_chain(caller_path)
    serving = load_chain(serving_path)
    failures = []
    failures += verify_chain("caller", caller)
    failures += verify_chain("serving", serving)
    reports = []
    if not failures:
        failures, reports = linked_verify(
            caller, serving, serving_hosts, serving_es, caller_es)
    return failures, reports


if __name__ == "__main__":
    # Positional args: caller.cbor serving.cbor hosts(comma-sep) serving_es caller_es
    f, r = verify(sys.argv[1], sys.argv[2], sys.argv[3].split(","),
                  sys.argv[4], sys.argv[5])
    for line in f:
        print("FAIL", line)
    for line in r:
        print("REPORT", line)
    print("RESULT", "FAIL" if f else "PASS")
    sys.exit(1 if f else 0)
