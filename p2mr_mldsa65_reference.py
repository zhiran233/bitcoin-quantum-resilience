"""Reference serialization for P2MR ML-DSA-65 authorization.

BSD-3-Clause. This module covers consensus message and commitment bytes; an
FIPS 204 implementation supplies ML-DSA.Sign and ML-DSA.Verify.
"""

from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256, sha384


LEAF_VERSION = 0xC4
CONTROL_BYTE = 0xC5
CONTEXT = b"Bitcoin-P2MR-MLDSA65"
PREFIX = b"Bitcoin-P2MR-MLDSA65-TX\x00"
PK_SIZE = 1952
SIG_SIZE = 3309


def compact_size(n: int) -> bytes:
    if n < 0 or n > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("CompactSize out of range")
    if n < 253:
        return bytes((n,))
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def u32(n: int) -> bytes:
    return n.to_bytes(4, "little")


def u64(n: int) -> bytes:
    return n.to_bytes(8, "little")


@lru_cache(maxsize=None)
def _tag_hash(tag: str) -> bytes:
    """SHA256(tag) for a BIP340-style tagged hash.

    Only "TapLeaf" / "TapBranch" occur in this module, but the tag is
    hashed again on every leaf / branch hash (up to 128 Merkle levels
    per input). Caching it saves one SHA256 per tagged_hash() call
    with no change to the output bytes.
    """
    return sha256(tag.encode("ascii")).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = _tag_hash(tag)
    return sha256(t + t + msg).digest()


def transcript_hash(tag: str, data: bytes) -> bytes:
    domain = b"Bitcoin-P2MR-MLDSA65/" + tag.encode("ascii") + b"\x00"
    return sha384(domain + data).digest()


def leaf_script(pubkey: bytes) -> bytes:
    if len(pubkey) != PK_SIZE:
        raise ValueError("ML-DSA-65 public key must be 1952 bytes")
    return sha256(pubkey).digest()


def leaf_hash(pubkey: bytes) -> bytes:
    script = leaf_script(pubkey)
    return tagged_hash("TapLeaf", bytes((LEAF_VERSION,)) + compact_size(len(script)) + script)


def branch_hash(a: bytes, b: bytes) -> bytes:
    if len(a) != 32 or len(b) != 32:
        raise ValueError("branch children must be 32 bytes")
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


def p2mr_output(primary_pubkey: bytes, recovery_pubkey: bytes) -> bytes:
    root = branch_hash(leaf_hash(primary_pubkey), leaf_hash(recovery_pubkey))
    return b"\x52\x20" + root


@dataclass(frozen=True)
class TxOut:
    value: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return u64(self.value) + compact_size(len(self.script_pubkey)) + self.script_pubkey


@dataclass(frozen=True)
class TxIn:
    prev_txid_wire: bytes
    prev_index: int
    sequence: int


@dataclass(frozen=True)
class Tx:
    version: int
    lock_time: int
    inputs: tuple[TxIn, ...]
    outputs: tuple[TxOut, ...]


def signature_message(tx: Tx, spent: tuple[TxOut, ...], input_index: int, pubkey: bytes) -> bytes:
    if not tx.inputs or len(tx.inputs) != len(spent):
        raise ValueError("all spent outputs are required")
    if not 0 <= input_index < len(tx.inputs):
        raise ValueError("input index out of range")
    if not -(1 << 31) <= tx.version < (1 << 31):
        raise ValueError("transaction version out of int32 range")
    prevouts = [compact_size(len(tx.inputs))]
    amounts = [compact_size(len(tx.inputs))]
    script_pubkeys = [compact_size(len(tx.inputs))]
    sequences = [compact_size(len(tx.inputs))]
    for txin, prevout in zip(tx.inputs, spent):
        if len(txin.prev_txid_wire) != 32:
            raise ValueError("prevout hash must be 32 wire-order bytes")
        prevouts.extend((txin.prev_txid_wire, u32(txin.prev_index)))
        amounts.append(u64(prevout.value))
        script_pubkeys.extend((compact_size(len(prevout.script_pubkey)), prevout.script_pubkey))
        sequences.append(u32(txin.sequence))
    outputs = [compact_size(len(tx.outputs))]
    outputs.extend(out.serialize() for out in tx.outputs)
    parts = [
        PREFIX,
        u32(tx.version & 0xFFFFFFFF),
        u32(tx.lock_time),
        compact_size(len(tx.inputs)),
        transcript_hash("prevouts", b"".join(prevouts)),
        transcript_hash("amounts", b"".join(amounts)),
        transcript_hash("scriptPubKeys", b"".join(script_pubkeys)),
        transcript_hash("sequences", b"".join(sequences)),
        compact_size(len(tx.outputs)),
        transcript_hash("outputs", b"".join(outputs)),
        u32(input_index),
        leaf_hash(pubkey),
    ]
    return b"".join(parts)


def vector() -> tuple[bytes, bytes, bytes]:
    """Synthetic serialization vector; repeated-byte keys are not FIPS test keys."""
    primary = bytes((0x22,)) * PK_SIZE
    recovery = bytes((0x33,)) * PK_SIZE
    spent = (TxOut(100_000, p2mr_output(primary, recovery)),)
    tx = Tx(
        version=2,
        lock_time=0,
        inputs=(TxIn(bytes((0x11,)) * 32, 1, 0xFFFFFFFD),),
        outputs=(TxOut(99_000, b"\x51"),),
    )
    return leaf_script(primary), spent[0].script_pubkey, signature_message(tx, spent, 0, primary)


if __name__ == "__main__":
    script, output, message = vector()
    print("leaf_script=" + script.hex())
    print("output=" + output.hex())
    print("message=" + message.hex())
