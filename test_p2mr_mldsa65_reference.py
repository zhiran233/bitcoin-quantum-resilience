"""Serialization and commitment vectors for the P2MR ML-DSA-65 BIP.

BSD-3-Clause.
"""

import unittest
from dataclasses import replace
from hashlib import sha256

from p2mr_mldsa65_reference import (
    PK_SIZE,
    _tag_hash,
    tagged_hash,
    Tx,
    TxIn,
    TxOut,
    branch_hash,
    leaf_hash,
    p2mr_output,
    signature_message,
    vector,
)


class ReferenceVectors(unittest.TestCase):
    def setUp(self):
        self.primary = b"\x22" * PK_SIZE
        self.recovery = b"\x33" * PK_SIZE
        self.spent = (TxOut(100_000, p2mr_output(self.primary, self.recovery)),)
        self.tx = Tx(2, 0, (TxIn(b"\x11" * 32, 1, 0xFFFFFFFD),), (TxOut(99_000, b"\x51"),))

    def test_fixed_vector(self):
        script, output, message = vector()
        self.assertEqual(script.hex(), "ba118867d8dae627389f32117ee64b1515713965e5694250971804293345354d")
        self.assertEqual(output.hex(), "522045a33df03d18916ea6038d703340e39244cae904130f7af3b5b1e0f73af95db1")
        self.assertEqual(message.hex(), "426974636f696e2d50324d522d4d4c44534136352d545800020000000000000001111111111111111111111111111111111111111111111111111111111111111101000000a08601000000000022522045a33df03d18916ea6038d703340e39244cae904130f7af3b5b1e0f73af95db1fdffffff01b882010000000000015100000000987520056e153766fd78b2ad9e7bbe642f5ce77e1d6a80fd33f72b5e283d8161")

    def test_branch_order_is_canonical(self):
        a, b = leaf_hash(self.primary), leaf_hash(self.recovery)
        self.assertEqual(branch_hash(a, b), branch_hash(b, a))

    def test_amount_and_output_are_bound(self):
        original = signature_message(self.tx, self.spent, 0, self.primary)
        changed_amount = signature_message(self.tx, (replace(self.spent[0], value=100_001),), 0, self.primary)
        changed_output = signature_message(replace(self.tx, outputs=(TxOut(98_999, b"\x51"),)), self.spent, 0, self.primary)
        self.assertNotEqual(original, changed_amount)
        self.assertNotEqual(original, changed_output)

    def test_tagged_hash_matches_manual_and_reuses_tag_digest(self):
        msg = b"test"
        tag_digest = sha256(b"TapLeaf").digest()
        self.assertEqual(tagged_hash("TapLeaf", msg), sha256(tag_digest + tag_digest + msg).digest())
        before = _tag_hash.cache_info()
        tagged_hash("TapLeaf", msg)
        after = _tag_hash.cache_info()
        self.assertEqual(after.hits, before.hits + 1)

    def test_wrong_input_data_is_rejected(self):
        with self.assertRaises(ValueError):
            signature_message(self.tx, (), 0, self.primary)
        with self.assertRaises(ValueError):
            signature_message(self.tx, self.spent, 1, self.primary)
        with self.assertRaises(ValueError):
            signature_message(self.tx, self.spent, 0, b"invalid")


if __name__ == "__main__":
    unittest.main()
