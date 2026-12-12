"""Exercise patched bitcoind consensus, loopback P2P and uncached block RPC costs."""

import argparse
import base64
import copy
import http.client
import json
import os
from pathlib import Path
import platform
import secrets
import shlex
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def detect_cpu():
    if platform.system() == 'Darwin':
        try:
            brand = subprocess.check_output(
                ['sysctl', '-n', 'machdep.cpu.brand_string'],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if brand:
                return brand
        except (OSError, subprocess.SubprocessError):
            pass
        return platform.processor() or platform.machine() or 'unknown'
    cpuinfo = Path('/proc/cpuinfo')
    try:
        for line in cpuinfo.read_text(errors='ignore').splitlines():
            if ':' in line:
                key, val = line.split(':', 1)
                if key.strip() in ('model name', 'Hardware', 'Processor', 'cpu model', 'Model') and val.strip():
                    return val.strip()
    except OSError:
        pass
    return platform.processor() or platform.machine() or 'unknown'


def detect_cxx():
    raw = os.environ.get('CXX', '').strip()
    cxx_tokens = []
    if raw:
        try:
            cxx_tokens = [t for t in shlex.split(raw) if t]
        except ValueError:
            cxx_tokens = raw.split()
    if not cxx_tokens or cxx_tokens[0].startswith('-'):
        cxx_tokens = [shutil.which('c++') or shutil.which('g++') or shutil.which('clang++') or 'c++']
    try:
        lines = subprocess.check_output([*cxx_tokens, '--version'], text=True, stderr=subprocess.STDOUT).splitlines()
        if lines and lines[0].strip():
            return lines[0].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ' '.join(cxx_tokens)


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def wait_for(check, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if check():
                return
        except (OSError, RuntimeError):
            pass
        time.sleep(.05)
    raise RuntimeError('condition timed out')


class Node:
    def __init__(self, binary, directory, threads):
        self.directory = Path(directory)
        self.directory.mkdir()
        self.rpcport, self.p2pport = port(), port()
        password = secrets.token_hex(24)
        self.auth = 'Basic ' + base64.b64encode(('pqc:' + password).encode()).decode()
        self.directory.joinpath('bitcoin.conf').write_text(f'regtest=1\nserver=1\nrpcuser=pqc\nrpcpassword={password}\n[regtest]\nrpcport={self.rpcport}\nport={self.p2pport}\n')
        self.log = open(self.directory / 'process.log', 'w')
        self.process = subprocess.Popen([str(binary), '-datadir=' + str(self.directory), '-bind=127.0.0.1', '-listenonion=0', '-discover=0', '-dnsseed=0', '-fixedseeds=0', '-connect=0', '-acceptnonstdtxn=1', '-limitclustersize=2000', '-persistmempool=0', '-assumevalid=0', '-par=' + str(threads)], stdout=self.log, stderr=self.log)
        try:
            wait_for(lambda: self.rpc('getblockchaininfo')['chain'] == 'regtest')
        except Exception:
            self.process.terminate()
            self.process.wait(timeout=20)
            self.log.close()
            raise RuntimeError(self.directory.joinpath('process.log').read_text())

    def rpc(self, method, *params):
        c = http.client.HTTPConnection('127.0.0.1', self.rpcport, timeout=120)
        try:
            c.request('POST', '/', json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}), {'Authorization': self.auth, 'Content-Type': 'application/json'})
            value = json.loads(c.getresponse().read())
        finally:
            c.close()
        if value.get('error'):
            raise RuntimeError(str(value['error']))
        return value['result']

    def close(self):
        try:
            self.rpc('stop')
        except (OSError, RuntimeError):
            self.process.terminate()
        self.process.wait(timeout=30)
        self.log.close()


class Wallet:
    def __init__(self, binary):
        self.process = subprocess.Popen([str(binary), 'core-wallet'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.info = json.loads(self.process.stdout.readline())
        self.script = bytes.fromhex(self.info['script'])

    def sign(self, coins, outputs=None, recovery=False, context=None, locktime=0):
        if outputs is None:
            outputs = [(sum(c[2] for c in coins) - 100000, self.script)]
        request = {'tx': {'version': 2, 'lock_time': locktime, 'inputs': [{'prev': {'txid': list(bytes.fromhex(c[0])[::-1]), 'index': c[1]}, 'sequence': 0xfffffffd} for c in coins], 'outputs': [{'value': value, 'script': list(script)} for value, script in outputs], 'witnesses': []}, 'spent': [{'value': c[2], 'script': list(c[3])} for c in coins], 'recovery': recovery}
        if context is not None:
            request['context'] = context
        self.process.stdin.write(json.dumps(request) + '\n')
        self.process.stdin.flush()
        value = json.loads(self.process.stdout.readline())
        return tx_from_hex(value['raw']), value

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=20)


def make_block(node, txs, script, extra=0):
    tip = node.rpc('getblockchaininfo')
    header = node.rpc('getblockheader', tip['bestblockhash'])
    coinbase = create_coinbase(tip['blocks'] + 1, script_pubkey=CScript(script))
    coinbase.vin[0].scriptSig = CScript(bytes(coinbase.vin[0].scriptSig) + bytes([extra & 255]))
    block = create_block(int(tip['bestblockhash'], 16), coinbase, ntime=max(header['time'] + 1, int(time.time())), txlist=txs)
    add_witness_commitment(block)
    block.solve()
    return block


def submit(node, block):
    return node.rpc('submitblock', block.serialize().hex())


def sync(nodes):
    target = nodes[0].rpc('getbestblockhash')
    wait_for(lambda: all(n.rpc('getbestblockhash') == target for n in nodes))


def mutate(tx, kind):
    tx = copy.deepcopy(tx)
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    if kind == 'signature':
        b = bytearray(stack[0]); b[100] ^= 1; stack[0] = bytes(b)
    elif kind == 'signature_encoding':
        stack[0] = b'\xff' * 3309
    elif kind == 'public_key':
        b = bytearray(stack[1]); b[100] ^= 1; stack[1] = bytes(b)
    elif kind == 'merkle_path':
        b = bytearray(stack[3]); b[-1] ^= 1; stack[3] = bytes(b)
    elif kind == 'control_parity':
        stack[3] = b'\xc4' + stack[3][1:]
    elif kind == 'annex':
        stack.append(b'\x50\x00')
    elif kind == 'signature_size':
        stack[0] = stack[0][:-1]
    elif kind == 'extra_item':
        stack.insert(0, b'')
    elif kind == 'outputs':
        tx.vout[0].nValue += 1
    elif kind == 'sequence':
        tx.vin[0].nSequence -= 1
    elif kind == 'version':
        tx.version = 3
    elif kind == 'locktime':
        tx.nLockTime = 1
    return tx


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--core-source', type=Path, required=True)
    parser.add_argument('--bitcoind', type=Path, required=True)
    parser.add_argument('--bitforge', type=Path, default=ROOT / 'bitforge/target/release/bitforge')
    parser.add_argument('--repeats', type=int, default=7)
    parser.add_argument('--skip-benchmark', action='store_true')
    parser.add_argument('--output', type=Path, default=ROOT / 'core-pqc/results/native-regtest.json')
    args = parser.parse_args()
    sys.path.insert(0, str(args.core_source / 'test/functional'))
    global CScript, create_coinbase, create_block, add_witness_commitment, tx_from_hex
    from test_framework.script import CScript
    from test_framework.blocktools import create_coinbase, create_block, add_witness_commitment
    from test_framework.messages import tx_from_hex
    from hashlib import sha256
    from p2mr_mldsa65_reference import leaf_hash
    wallet = Wallet(args.bitforge)
    nodes = []
    checks = []
    def check(name, condition, **evidence):
        if not condition:
            raise AssertionError((name, evidence))
        checks.append({'name': name, 'passed': True, **evidence})
        print(name, flush=True)
    temporary = tempfile.TemporaryDirectory(prefix='p2mr-native-')
    try:
        directory = temporary.name
        for j in range(3):
            nodes.append(Node(args.bitcoind, Path(directory) / str(j), 1 if j == 0 else 4))
        nodes[0].rpc('addnode', '127.0.0.1:' + str(nodes[1].p2pport), 'onetry')
        nodes[1].rpc('addnode', '127.0.0.1:' + str(nodes[2].p2pport), 'onetry')
        wait_for(lambda: all(n.rpc('getconnectioncount') > 0 for n in nodes))
        coinbases = []
        for j in range(103):
            b = make_block(nodes[0], [], wallet.script)
            check_result = submit(nodes[0], b)
            if check_result is not None:
                raise AssertionError(check_result)
            cb = b.vtx[0]
            coinbases.append((cb.txid_hex, 0, cb.vout[0].nValue, wallet.script))
        sync(nodes)
        depth0 = b'\x52\x20' + leaf_hash(bytes.fromhex(wallet.info['pk']))
        outputs = [(1000000, wallet.script)] * 1024 + [(1000000, depth0)]
        outputs.append((coinbases[0][2] - 1025000000 - 100000, wallet.script))
        funding, _ = wallet.sign([coinbases[0]], outputs)
        native = nodes[0].rpc('testmempoolaccept', [funding.serialize().hex()])[0]
        check('native_mempool_valid', native['allowed'], result=native)
        bad_raw = mutate(funding, 'signature').serialize().hex()
        rejected = [n.rpc('testmempoolaccept', [bad_raw])[0] for n in nodes]
        check('native_mempool_reject_signature', all(not r['allowed'] and 'Invalid ML-DSA-65 signature' in json.dumps(r) for r in rejected), results=rejected)
        tip = nodes[0].rpc('getbestblockhash')
        for kind in ['signature', 'signature_encoding', 'public_key', 'merkle_path', 'control_parity', 'annex', 'signature_size', 'extra_item', 'outputs', 'sequence', 'version', 'locktime']:
            bad = mutate(funding, kind)
            reasons = [submit(n, make_block(n, [bad], wallet.script, extra=j)) for j, n in enumerate(nodes)]
            if kind in {'signature', 'signature_encoding', 'outputs', 'sequence', 'version', 'locktime'}:
                assert all('Invalid ML-DSA-65 signature' in r for r in reasons), reasons
            check('reject_' + kind, all(isinstance(r, str) and r for r in reasons) and all(n.rpc('getbestblockhash') == tip for n in nodes), reasons=reasons)
        wrong, _ = wallet.sign([coinbases[0]], outputs, context='different-context')
        reasons = [submit(n, make_block(n, [wrong], wallet.script, extra=j)) for j, n in enumerate(nodes)]
        check('reject_context', all('Invalid ML-DSA-65 signature' in r for r in reasons), reasons=reasons)
        wrong_coin = list(coinbases[0]); wrong_coin[2] -= 1
        wrong, _ = wallet.sign([wrong_coin], outputs)
        reasons = [submit(n, make_block(n, [wrong], wallet.script, extra=j)) for j, n in enumerate(nodes)]
        check('reject_spent_amount', all('Invalid ML-DSA-65 signature' in r for r in reasons), reasons=reasons)
        nodes[0].rpc('sendrawtransaction', funding.serialize().hex())
        wait_for(lambda: all(funding.txid_hex in n.rpc('getrawmempool') for n in nodes))
        check('p2p_mempool_relay', True, nodes=3)
        good_block = make_block(nodes[0], [funding], wallet.script)
        check('native_block_valid', submit(nodes[0], good_block) is None)
        sync(nodes)
        check('p2p_block_relay', all(n.rpc('gettxout', funding.txid_hex, 0) is not None for n in nodes))
        coins = [(funding.txid_hex, i, 1000000, wallet.script) for i in range(1024)]
        bad0, _ = wallet.sign([(funding.txid_hex, 1024, 1000000, depth0)])
        bad0.wit.vtxinwit[0].scriptWitness.stack[3] = b'\xc5'
        reasons = [submit(n, make_block(n, [bad0], wallet.script, extra=j)) for j, n in enumerate(nodes)]
        check('reject_c4_depth_zero_matching_root', all(r for r in reasons), reasons=reasons)
        recovery, _ = wallet.sign(coins[:1], recovery=True)
        rb = make_block(nodes[0], [recovery], wallet.script)
        check('recovery_leaf_valid', submit(nodes[0], rb) is None)
        sync(nodes)
        rh = nodes[0].rpc('getbestblockhash')
        for n in nodes:
            n.rpc('invalidateblock', rh)
        check('reorg_restores_utxo', all(n.rpc('gettxout', funding.txid_hex, 0, False) is not None for n in nodes))
        for n in nodes:
            n.rpc('reconsiderblock', rh)
        sync(nodes)
        check('reorg_reconnects_pqc', all(n.rpc('gettxout', funding.txid_hex, 0, False) is None for n in nodes))
        restored = make_block(nodes[0], [], wallet.script)
        check('post_reorg_block', submit(nodes[0], restored) is None)
        sync(nodes)
        coins = coins[1:]
        swap, _ = wallet.sign(coins[:2])
        swap.wit.vtxinwit.reverse()
        reasons = [submit(n, make_block(n, [swap], wallet.script, extra=j)) for j, n in enumerate(nodes)]
        check('reject_input_index_swap', all('Invalid ML-DSA-65 signature' in r for r in reasons), reasons=reasons)
        over, overmeta = wallet.sign(coins[:450])
        accepted = [n.rpc('testmempoolaccept', [over.serialize().hex()])[0] for n in nodes]
        check('large_transaction_linear_message', all(r['allowed'] for r in accepted) and overmeta['message_bytes'] < 16777216, bytes=overmeta['message_bytes'], results=accepted)
        overblock = make_block(nodes[0], [over], wallet.script)
        check('large_transaction_block_fits_weight_limit', overmeta['message_bytes'] < 16777216 and overblock.get_weight() < 4000000, bytes=overmeta['message_bytes'], weight=overblock.get_weight())
        a, am = wallet.sign(coins[:320])
        b, bm = wallet.sign(coins[320:640])
        both = make_block(nodes[0], [a, b], wallet.script)
        check('aggregate_linear_message_cost', am['message_bytes'] + bm['message_bytes'] < 16777216 and both.get_weight() < 4000000, bytes=am['message_bytes'] + bm['message_bytes'], weight=both.get_weight())
        check('cache_transaction_a', nodes[0].rpc('testmempoolaccept', [a.serialize().hex()])[0]['allowed'])
        check('cache_transaction_b', nodes[0].rpc('testmempoolaccept', [b.serialize().hex()])[0]['allowed'])
        nodes[0].rpc('sendrawtransaction', a.serialize().hex())
        nodes[0].rpc('sendrawtransaction', b.serialize().hex())
        wait_for(lambda: all(a.txid_hex in n.rpc('getrawmempool') and b.txid_hex in n.rpc('getrawmempool') for n in nodes))
        template = nodes[0].rpc('getblocktemplate', {'rules': ['segwit']})
        chosen = {x['txid'] for x in template['transactions']} & {a.txid_hex, b.txid_hex}
        check('block_assembler_includes_linear_transcripts', len(chosen) == 2, selected=len(chosen))
        for n in nodes:
            for peer in n.rpc('getpeerinfo'):
                try:
                    n.rpc('disconnectnode', '', peer['id'])
                except RuntimeError as e:
                    if 'not found' not in str(e):
                        raise
        rows = []
        for count in ([] if args.skip_benchmark else [1, 8, 64, 256, 448]):
            timings = {1: [], 4: []}
            for sample in range(args.repeats + 1):
                tx, meta = wallet.sign(coins[:count], locktime=sample)
                for node, threads in [(nodes[0], 1), (nodes[2], 4)]:
                    block = make_block(node, [tx], wallet.script, extra=sample)
                    started = time.perf_counter_ns()
                    accepted = submit(node, block)
                    elapsed = time.perf_counter_ns() - started
                    check_name = f'bench_{threads}_{count}_{sample}'
                    if accepted is not None:
                        raise AssertionError((check_name, accepted))
                    if sample:
                        timings[threads].append(elapsed / 1000000)
                    node.rpc('invalidateblock', node.rpc('getbestblockhash'))
            for threads, samples in timings.items():
                rows.append({'inputs': count, 'script_threads': threads, 'tx_weight': meta['weight'], 'message_bytes': meta['message_bytes'], 'samples_ms': samples, 'median_ms': statistics.median(samples), 'min_ms': min(samples), 'max_ms': max(samples)})
            print('bench', count, {t: statistics.median(v) for t, v in timings.items()}, flush=True)
        info = nodes[0].rpc('getnetworkinfo')
        result = {'schema': 1, 'core_commit': subprocess.check_output(['git', '-C', str(args.core_source), 'rev-parse', 'HEAD'], text=True).strip(), 'patch_sha256': sha256((ROOT / 'core-pqc/bitcoin-core-v32.1-p2mr-pqc.patch').read_bytes()).hexdigest(), 'core_version': info['subversion'], 'bitcoind_sha256': sha256(args.bitcoind.read_bytes()).hexdigest(), 'verifier_source_sha256': sha256((ROOT / 'core-pqc/crypto/src/lib.rs').read_bytes()).hexdigest(), 'native_consensus': True, 'ffi': 'in-process statically linked libcrux-ml-dsa 0.0.13', 'network': 'three bitcoind processes, loopback P2P, independent datadirs', 'measurement': 'submitblock RPC wall time, full uncached block connection, fresh tx per sample, one warmup excluded; signing and block construction excluded', 'hardware': {'machine': platform.machine(), 'cpu': detect_cpu(), 'os': platform.platform()}, 'toolchain': {'python': platform.python_version(), 'rustc': subprocess.check_output([shutil.which('rustc') or str(Path.home() / '.cargo/bin/rustc'), '--version'], text=True).strip(), 'cxx': detect_cxx()}, 'repeats': args.repeats, 'checks': checks, 'benchmarks': rows}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + '\n')
        print('saved', args.output, flush=True)
    finally:
        for n in nodes:
            n.close()
        wallet.close()
        temporary.cleanup()


if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))
    main()
