"""Shared encoding helpers for the Agent Execution Evidence reproduction.

Implements only the pieces of draft-thaha-scitt-agent-execution-evidence-04
that the experiment exercises:

- Execution Receipts as CBOR maps with the integer keys of Section 6.7.
- record-hash: SHA-256 over the canonical (deterministic) CBOR encoding of
  the receipt map (Section 6.7.1).
- digest values as [alg, value] with alg = -16 (SHA-256) (Section 5).
- call_digest for HTTP: SHA-256 over the deterministic CBOR encoding of
  [method, request-target, content-digest] (Section 6.7).

The producer uses this module. The verifier (verifier.py) deliberately does
NOT import it; it re-implements the same computations from the draft text so
that the two sides share nothing but the cbor2 library and the draft.
"""

import hashlib

import cbor2

SHA256_ALG = -16  # COSE Algorithms registry value for SHA-256 (draft Section 5)
ZERO32 = b"\x00" * 32

# record_type values (draft Section 6.7)
RT_TASK_START = 1
RT_TASK_END = 2
RT_INFERENCE = 3
RT_TOOL_CALL = 4
RT_TOOL_RESULT = 5
RT_EGRESS = 6
RT_ADMISSION = 7

# decision values
DEC_ALLOW = 1
DEC_BLOCK = 2

# decision_point values
DP_MODEL = 1
DP_TOOL = 2
DP_NETWORK = 3
DP_INGRESS = 4

AEE_TYPE_EXECUTION_RECEIPT = 5


def canonical(obj) -> bytes:
    """Deterministic CBOR encoding (RFC 8949 Section 4.2)."""
    return cbor2.dumps(obj, canonical=True)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def digest_of(data: bytes):
    """A draft `digest` value committing to the SHA-256 of `data`."""
    return [SHA256_ALG, sha256(data)]


def record_hash(receipt: dict) -> bytes:
    """Section 6.7.1: SHA-256 over the canonical encoding of the receipt."""
    return sha256(canonical(receipt))


def call_digest_http(method: str, request_target: str, content: bytes) -> bytes:
    """Section 6.7 `call_digest` for HTTP.

    SHA-256 over the deterministic CBOR encoding of the array
    [method, request-target, content-digest], where content-digest is the
    SHA-256 digest of the message content as a byte string.
    """
    content_digest = sha256(content)
    return sha256(canonical([method, request_target, content_digest]))


class ChainBuilder:
    """Builds one Evidence Chain: assigns seq and prev_hash per Section 6.7.1."""

    def __init__(self, agent_id: str, policy_pack_digest, config_digest, principal):
        self.agent_id = agent_id
        self.policy_pack_digest = policy_pack_digest
        self.config_digest = config_digest
        self.principal = principal
        self.receipts: list[dict] = []

    def add(self, record_type: int, decision: int, ts: int, task_seq: int,
            extra: dict | None = None) -> dict:
        seq = len(self.receipts)
        prev = ZERO32 if seq == 0 else record_hash(self.receipts[-1])
        receipt = {
            1: AEE_TYPE_EXECUTION_RECEIPT,
            2: seq,
            3: prev,
            4: record_type,
            6: decision,
            7: self.policy_pack_digest,
            8: self.config_digest,
            9: self.agent_id,
            10: self.principal,
            11: task_seq,
            14: ts,
        }
        if extra:
            receipt.update(extra)
        self.receipts.append(receipt)
        return receipt


def write_chain(path: str, receipts: list[dict]) -> None:
    """A chain file is one CBOR array of receipt maps, in seq order."""
    with open(path, "wb") as f:
        f.write(canonical(receipts))
