"""Linear message construction and validation behavior."""
import json
from pathlib import Path
import unittest
from dataclasses import replace
from unittest.mock import patch

import p2mr_mldsa65_verify as v
from p2mr_mldsa65_reference import (
    Tx, TxIn, TxOut, PK_SIZE, SIG_SIZE, CONTROL_BYTE, CONTEXT,
    leaf_hash, leaf_script, p2mr_output, signature_message,
)


def fixture(n=2, script_size=1):
    keys = [bytes([i % 250 + 1]) * PK_SIZE for i in range(n)]
    recovery = b'\xff' * PK_SIZE
    spent = tuple(TxOut(2000, p2mr_output(k, recovery)) for k in keys)
    tx = Tx(2, 0, tuple(TxIn(i.to_bytes(32, 'little'), i, 0xfffffffd) for i in range(n)),
            (TxOut(1000, b'\x51' * script_size),))
    witnesses = tuple((bytes(SIG_SIZE), k, leaf_script(k), bytes([CONTROL_BYTE]) + leaf_hash(recovery)) for k in keys)
    return tx, spent, witnesses


class MessageAccountingTests(unittest.TestCase):
    def test_one_serialization_per_input_and_distinct_messages(self):
        for n in (1, 8, 32):
            with self.subTest(n=n):
                tx, spent, ws = fixture(n)
                expected = [signature_message(tx, spent, i, w[1]) for i, w in enumerate(ws)]
                with patch.object(v, 'signature_message', wraps=signature_message) as serialize, patch.object(v.ML_DSA_65, 'verify', return_value=True) as verify:
                    self.assertTrue(v.validate_transaction(tx, spent, ws))
                    self.assertEqual(serialize.call_count, n)
                    self.assertEqual([c.args[1] for c in verify.call_args_list], expected)
                    self.assertEqual(len(set(expected)), n)

    def test_message_size_is_fixed_apart_from_compact_size_count_encoding(self):
        sizes = []
        for n in (1, 8, 32, 252, 253):
            tx, spent, ws = fixture(n)
            sizes.append(len(signature_message(tx, spent, n - 1, ws[-1][1])))
        self.assertEqual(len(set(sizes[:4])), 1)
        self.assertEqual(sizes[4] - sizes[3], 2)

        tx, spent, ws = fixture(2, 65536)
        self.assertEqual(len(signature_message(tx, spent, 0, ws[0][1])), sizes[0])

    def test_message_ceiling_is_checked_before_signature_verification(self):
        tx, spent, ws = fixture(2)
        total = len(signature_message(tx, spent, 0, ws[0][1])) * len(tx.inputs)
        with patch.object(v, 'MAX_BLOCK_MESSAGE_BYTES', total), patch.object(v.ML_DSA_65, 'verify', return_value=True):
            self.assertTrue(v.validate_transaction(tx, spent, ws))
        with patch.object(v, 'MAX_BLOCK_MESSAGE_BYTES', total - 1), patch.object(v.ML_DSA_65, 'verify') as verify:
            self.assertFalse(v.validate_transaction(tx, spent, ws))
            verify.assert_not_called()

    def test_malformed_later_witness_rejected_before_crypto(self):
        tx, spent, ws = fixture()
        w = ws[1]
        bads = {
            'empty witness': (),
            'one item': (b'',),
            'missing item': w[:3],
            'extra item': w + (b'extra',),
            'short key': (w[0], b'short', *w[2:]),
            'short signature': (b'short', *w[1:]),
            'short script': (*w[:2], b'bad', w[3]),
            'wrong script hash': (*w[:2], bytes(32), w[3]),
            'short control': (*w[:3], b'bad'),
            'unaligned control': (*w[:3], bytes([CONTROL_BYTE]) + bytes(33)),
            'oversized control': (*w[:3], bytes([CONTROL_BYTE]) + bytes(4097)),
            'wrong control byte': (*w[:3], b'\x00' + w[3][1:]),
            'wrong Merkle path': (*w[:3], bytes([CONTROL_BYTE]) + bytes(32)),
        }
        for name, bad in bads.items():
            with self.subTest(case=name), patch.object(v.ML_DSA_65, 'verify') as verify:
                self.assertFalse(v.validate_transaction(tx, spent, (ws[0], bad)))
                verify.assert_not_called()

    def test_invalid_transaction_fields_rejected(self):
        tx, spent, ws = fixture()
        cases = [replace(tx, version=2**31), replace(tx, lock_time=-1),
                 replace(tx, inputs=(replace(tx.inputs[0], prev_txid_wire=b'bad'), tx.inputs[1])),
                 replace(tx, inputs=(replace(tx.inputs[0], sequence=2**32), tx.inputs[1])),
                 replace(tx, inputs=(tx.inputs[0], tx.inputs[0])), replace(tx, outputs=())]
        for bad in cases:
            with patch.object(v.ML_DSA_65, 'verify') as verify:
                self.assertFalse(v.validate_transaction(bad, spent, ws))
                verify.assert_not_called()

    def test_authorization_shape(self):
        tx, spent, ws = fixture()
        w = ws[0]
        bads = [(b'short', *w[1:]), (w[0], w[1], b'bad', w[3]),
                (*w[:3], b'bad'), (*w[:3], b'\x00' + w[3][1:])]
        for bad in bads:
            with patch.object(v.ML_DSA_65, 'verify') as verify:
                self.assertFalse(v.validate_authorization(tx, spent, 0, bad))
                verify.assert_not_called()

    def test_real_signed_transaction_and_input_binding(self):
        keys = [v.ML_DSA_65.key_derive(bytes([i]) * 32) for i in (1, 2)]
        recovery, _ = v.ML_DSA_65.key_derive(b'\x03' * 32)
        tx, _, _ = fixture()
        spent = tuple(TxOut(2000, p2mr_output(pk, recovery)) for pk, _ in keys)
        ws = tuple((v.ML_DSA_65.sign(sk, signature_message(tx, spent, i, pk), ctx=CONTEXT, deterministic=True),
                    pk, leaf_script(pk), bytes([CONTROL_BYTE]) + leaf_hash(recovery)) for i, (pk, sk) in enumerate(keys))
        self.assertTrue(v.validate_transaction(tx, spent, ws))
        for i, w in enumerate(ws):
            self.assertTrue(v.validate_authorization(tx, spent, i, w))
        bad_signature = bytes([ws[1][0][0] ^ 1]) + ws[1][0][1:]
        self.assertFalse(v.validate_transaction(tx, spent, (ws[0], (bad_signature, *ws[1][1:]))))
        self.assertFalse(v.validate_transaction(tx, spent, ws[::-1]))
        self.assertFalse(v.validate_transaction(replace(tx, lock_time=1), spent, ws))

    def test_shipped_signed_two_input_vector(self):
        data = json.loads((Path(__file__).parent / 'bitforge/tests/vectors/authorization_two_inputs.json').read_text())
        raw = data['tx']
        tx = Tx(raw['version'], raw['lock_time'], tuple(TxIn(bytes.fromhex(h), i, s) for h, i, s in raw['inputs']),
                tuple(TxOut(n, bytes.fromhex(s)) for n, s in raw['outputs']))
        spent = tuple(TxOut(n, bytes.fromhex(s)) for n, s in data['spent'])
        ws = tuple(bytes.fromhex(x) for x in data['witness'])
        self.assertTrue(v.validate_authorization(tx, spent, data['signing_input'], ws))
        self.assertFalse(v.validate_authorization(tx, spent, 1 - data['signing_input'], ws))


if __name__ == '__main__': unittest.main()
