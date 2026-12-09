"""P2MR authorization validation with the FIPS 204 external interface."""

from hashlib import sha256

from dilithium_py.ml_dsa import ML_DSA_65

from p2mr_mldsa65_reference import (
    CONTEXT, CONTROL_BYTE, LEAF_VERSION, PK_SIZE, SIG_SIZE,
    branch_hash, compact_size, signature_message, tagged_hash,
)


MAX_BLOCK_MESSAGE_BYTES = 16_777_216
MAX_MONEY = 21_000_000 * 100_000_000


def _validate_witness(spent_output, witness):
    """Check witness shape and commitment before signature verification."""
    if len(witness) != 4:
        return False
    signature, pubkey, script, control = witness
    if len(signature) != SIG_SIZE or len(pubkey) != PK_SIZE or len(script) != 32:
        return False
    if len(control) < 33 or len(control) > 4097 or (len(control) - 1) % 32:
        return False
    if control[0] != CONTROL_BYTE or sha256(pubkey).digest() != script:
        return False
    root = tagged_hash("TapLeaf", bytes((LEAF_VERSION,)) + compact_size(len(script)) + script)
    for offset in range(1, len(control), 32):
        root = branch_hash(root, control[offset:offset + 32])
    return spent_output.script_pubkey == b"\x52\x20" + root


def _verify_message(pubkey, message, signature):
    return ML_DSA_65.verify(pubkey, message, signature, ctx=CONTEXT)


def validate_authorization(tx, spent, input_index, witness):
    if not 0 <= input_index < len(tx.inputs) or len(tx.inputs) != len(spent):
        return False
    if not _validate_witness(spent[input_index], witness):
        return False
    try:
        signature, pubkey, _, _ = witness
        message = signature_message(tx, spent, input_index, pubkey)
        return _verify_message(pubkey, message, signature)
    except (ValueError, OverflowError, IndexError):
        return False


def validate_transaction(tx, spent, witnesses):
    if not tx.inputs or not tx.outputs or len(spent) != len(tx.inputs):
        return False
    if len(witnesses) != len(tx.inputs):
        return False
    outpoints = [(x.prev_txid_wire, x.prev_index) for x in tx.inputs]
    if len(set(outpoints)) != len(outpoints):
        return False
    if any(not 0 <= x.value <= MAX_MONEY for x in (*spent, *tx.outputs)):
        return False
    if sum(x.value for x in tx.outputs) > sum(x.value for x in spent):
        return False
    if sum(x.value for x in spent) > MAX_MONEY:
        return False
    try:
        # Validate every witness before cryptography. Each message contains
        # fixed-size SHA-384 commitments to the shared transaction fields.
        if not all(_validate_witness(output, w) for output, w in zip(spent, witnesses)):
            return False
        first_message = signature_message(tx, spent, 0, witnesses[0][1])
        message_size = len(first_message)
        if len(tx.inputs) * message_size > MAX_BLOCK_MESSAGE_BYTES:
            return False
        for i, (signature, pubkey, _, _) in enumerate(witnesses):
            message = first_message if i == 0 else signature_message(tx, spent, i, pubkey)
            if not _verify_message(pubkey, message, signature):
                return False
        return True
    except (ValueError, OverflowError, IndexError):
        return False
