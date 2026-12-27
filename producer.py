#!/usr/bin/env python3
"""Producer: a simulated Calling Agent and Serving Party that each build an
Evidence Chain exactly as draft-thaha-scitt-agent-execution-evidence-04
Sections 6.7, 6.7.1, 6.7.2 and 6.7.3 describe, and write them to samples/.

The agent performs one Task containing two HTTP calls to a records service
run by a different operator. The Serving Party produces one `admission`
receipt per call received, on its own chain, linked to the caller's receipts
by caller_ref and call_digest.

Everything is deterministic (fixed timestamps and inputs) so runs are
byte-identical. No network, no signatures: agent_sig (key 15) is OPTIONAL in
the draft and is omitted; statements are modelled as individually registered
receipts, which the draft permits (Section 6.7.4), so no TS/COSE layer is
needed for the chain and linking mechanics under test.
"""

import hashlib
import os

from aee_common import (
    DEC_ALLOW, DP_INGRESS, DP_MODEL, DP_TOOL, RT_ADMISSION, RT_INFERENCE,
    RT_TASK_END, RT_TASK_START, RT_TOOL_CALL, RT_TOOL_RESULT, ChainBuilder,
    call_digest_http, digest_of, record_hash, sha256, write_chain,
)

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")

CALLER_ES = "es.caller.example"          # caller's Evidence Service (Issuer)
CALLER_AGENT_ID = "spiffe://caller.example/agent/assistant-1"
SERVING_ES = "es.serving.example"        # serving party's Evidence Service
SERVING_ID = "records-service-1"         # service_id of the Serving Party
SERVING_HOSTS = ["records.example.org"]  # `hosts` of the Serving Party Credential

BASE_TS = 1766728800000  # ms since epoch; fixed for determinism

POLICY_PACK_DIGEST = digest_of(b"policy-pack:caller:v1")
CONFIG_DIGEST = digest_of(b"config:caller:system-prompt+tools:v3")
SERVING_POLICY_PACK_DIGEST = digest_of(b"policy-pack:serving:v2")
SERVING_CONFIG_DIGEST = digest_of(b"config:serving:v1")

# The Principal is a natural person; each side stores only a peppered digest
# (draft Sections 6.7.2 and 10). The two peppers differ, so the two sides'
# `principal` values differ even though they name the same person; the link
# between the two records is principal_link, the SHA-256 of the token octets
# both sides hold (Section 6.7.3 rule 3).
PRINCIPAL_ID = b"user-8841"
CALLER_PRINCIPAL = {1: 1, 2: sha256(b"caller-pepper-0123456789abcdef" + PRINCIPAL_ID)}
SERVING_PRINCIPAL = {1: 1, 2: sha256(b"serving-pepper-0123456789abcde" + PRINCIPAL_ID)}

ACCESS_TOKEN = b"test-access-token-for-principal-link"
PRINCIPAL_LINK = sha256(ACCESS_TOKEN)
TXN = "txn-2026-1226-0001"
ACTOR_CHAIN = [CALLER_AGENT_ID]

# The two HTTP requests the agent makes to the Serving Party.
CALLS = [
    {
        "method": "POST",
        "request_target": "/v1/records/query?case=8841",
        "content": b'{"case": 8841, "fields": ["name", "status"]}',
        "response": b'{"name": "A. Example", "status": "open"}',
        "target": "POST /v1/records/query",
        "egress_host": "records.example.org",
    },
    {
        "method": "POST",
        "request_target": "/v1/records/query?case=8842",
        "content": b'{"case": 8842, "fields": ["name", "status"]}',
        "response": b'{"name": "B. Example", "status": "closed"}',
        "target": "POST /v1/records/query",
        "egress_host": "records.example.org",
    },
]


def build_chains():
    caller = ChainBuilder(CALLER_AGENT_ID, POLICY_PACK_DIGEST, CONFIG_DIGEST,
                          CALLER_PRINCIPAL)
    serving = ChainBuilder(SERVING_ID, SERVING_POLICY_PACK_DIGEST,
                           SERVING_CONFIG_DIGEST, SERVING_PRINCIPAL)

    ts = BASE_TS
    # seq 0: task_start, with memory_digest of the starting memory state.
    caller.add(RT_TASK_START, DEC_ALLOW, ts, task_seq=0,
               extra={26: digest_of(b"memory-state-at-task-start")})

    # seq 1: one inference; the model asks for the tool calls that follow.
    ts += 1000
    caller.add(RT_INFERENCE, DEC_ALLOW, ts, task_seq=0,
               extra={12: digest_of(b"model-request-1"),
                      13: digest_of(b"model-response-1"),
                      16: "model-x-2026-12-01",
                      18: DP_MODEL})

    caller_receipts_for_calls = []
    for i, call in enumerate(CALLS):
        # The request octets as seen at the caller's Decision Point.
        request_octets = (
            f"{call['method']} {call['request_target']} HTTP/1.1\r\n"
            f"Host: {call['egress_host']}\r\n\r\n".encode()
            + call["content"]
        )
        cd = call_digest_http(call["method"], call["request_target"],
                              call["content"])
        ts += 1000
        tc = caller.add(
            RT_TOOL_CALL, DEC_ALLOW, ts, task_seq=0,
            extra={5: 1,  # parent_seq: the inference that requested the call
                   12: digest_of(request_octets),
                   16: call["target"],
                   17: call["egress_host"],
                   18: DP_TOOL,
                   23: list(ACTOR_CHAIN),
                   24: PRINCIPAL_LINK,
                   25: TXN,
                   29: cd})
        caller_receipts_for_calls.append(tc)

        # The Serving Party receives the same request and computes its own
        # call_digest over what it received (Section 6.7.2: never taken from
        # the evidence presented). Same request, so the same digest.
        serving_cd = call_digest_http(call["method"], call["request_target"],
                                      call["content"])
        assert serving_cd == cd
        ts += 500
        serving.add(
            RT_ADMISSION, DEC_ALLOW, ts, task_seq=len(serving.receipts),
            extra={12: digest_of(request_octets),
                   16: call["target"],
                   18: DP_INGRESS,
                   20: CALLER_AGENT_ID,
                   21: {1: CALLER_ES, 2: tc[2], 3: record_hash(tc)},
                   22: {2: 2,  # assurance_level relied on
                        3: ts // 1000,  # status_checked_at, seconds
                        6: digest_of(ACCESS_TOKEN)},  # token_digest
                   23: list(ACTOR_CHAIN),
                   24: PRINCIPAL_LINK,
                   25: TXN,
                   29: serving_cd})

        ts += 500
        caller.add(RT_TOOL_RESULT, DEC_ALLOW, ts, task_seq=0,
                   extra={5: tc[2],  # parent_seq: the tool_call
                          13: digest_of(call["response"])})

    ts += 1000
    caller.add(RT_TASK_END, DEC_ALLOW, ts, task_seq=0,
               extra={26: digest_of(b"memory-state-at-task-end")})

    return caller.receipts, serving.receipts


def main():
    caller_receipts, serving_receipts = build_chains()
    write_chain(os.path.join(SAMPLES, "honest-caller.cbor"), caller_receipts)
    write_chain(os.path.join(SAMPLES, "honest-serving.cbor"), serving_receipts)
    print(f"caller chain: {len(caller_receipts)} receipts "
          f"(seq 0..{len(caller_receipts) - 1})")
    for r in caller_receipts:
        print(f"  seq {r[2]} type {r[4]} record-hash "
              f"{record_hash(r).hex()[:16]}...")
    print(f"serving chain: {len(serving_receipts)} receipts "
          f"(seq 0..{len(serving_receipts) - 1})")
    for r in serving_receipts:
        print(f"  seq {r[2]} type {r[4]} record-hash "
              f"{record_hash(r).hex()[:16]}...")
    print(f"serving party hosts (from its credential): {SERVING_HOSTS}")


if __name__ == "__main__":
    main()
