"""Bounded runtime storage and atomic, monotonic Anvil checkpoints.

No pruning of transactions, receipts or immutable review checkpoints. Only the
runtime's own working dump and rolling previous checkpoint are replaceable.
"""
import collections
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import time

GIB = 1024 ** 3
START_RESERVE = 8 * GIB
SCAN_RESERVE = 5 * GIB
STOP_RESERVE = 3 * GIB
CACHE_STATES = 128
MAX_HEARTBEAT_AGE = 120
HISTORY_ADDRESS = '0x0000f90827f1c53a10cb7a02335b175320002935'
HISTORY_WINDOW = 8191
# EIP-2935 runtime bytecode; address alone does not authorize mutable storage.
HISTORY_CODE = '0x3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500'


def _quantity(value):
    if type(value) is int:
        number = value
    elif isinstance(value, str) and value.startswith('0x') and len(value) > 2:
        number = int(value[2:], 16)
    else:
        raise ValueError('Invalid block quantity')
    if not 0 <= number < 2**256:
        raise ValueError('Invalid block quantity range')
    return number


def _hex_bytes(value, size=None):
    if not isinstance(value, str) or not value.startswith('0x'):
        raise ValueError('Invalid block bytes')
    raw = bytes.fromhex(value[2:])
    if len(value[2:]) != len(raw)*2 or (size is not None and len(raw) != size):
        raise ValueError('Invalid block field length')
    return raw


def _header_hash(header):
    """Ethereum RLP/Keccak header hash, including the pinned Prague fields."""
    import rlp
    from eth_hash.auto import keccak
    required = [('parentHash',32),('sha3Uncles',32),('miner',20),('stateRoot',32),
                ('transactionsRoot',32),('receiptsRoot',32),('logsBloom',256),
                ('difficulty',None),('number',None),('gasLimit',None),('gasUsed',None),
                ('timestamp',None),('extraData',-1),('mixHash',32),('nonce',8)]
    optional = [('baseFeePerGas',None),('withdrawalsRoot',32),('blobGasUsed',None),
                ('excessBlobGas',None),('parentBeaconBlockRoot',32),('requestsHash',32)]
    if set(header) - {name for name,_ in required+optional}:
        raise ValueError('Unsupported block header field')
    fields=[];missing=False
    for name,size in required+optional:
        if name not in header:
            if (name,size) in required:raise ValueError('Incomplete block header')
            missing=True;continue
        if missing:raise ValueError('Noncontiguous optional header fields')
        if size is None:
            n=_quantity(header[name]);fields.append(n.to_bytes((n.bit_length()+7)//8,'big'))
        else:
            raw=_hex_bytes(header[name],None if size==-1 else size)
            if size==-1 and len(raw)>32:raise ValueError('Oversized block extraData')
            fields.append(raw)
    return '0x'+keccak(rlp.encode(fields)).hex()


def _history_account(contracts):
    matches=[v for k,v in contracts.items() if k.lower()==HISTORY_ADDRESS]
    if len(matches)>1:raise ValueError('Duplicate history contract address')
    if not matches:return None
    account=matches[0]
    if account['code'].lower()!=HISTORY_CODE:
        raise ValueError('Unexpected history system-contract code')
    return account


def _history_slots(account):
    slots={}
    for key,value in account['storage'].items():
        slot=_quantity(key)
        if slot>=HISTORY_WINDOW or slot in slots:raise ValueError('Invalid history storage slot')
        slots[slot]=_quantity(value)
    return slots


def _history_continuity(before, after, genesis_window=None):
    old=_history_account(before['contracts']);new=_history_account(after['contracts'])
    if old is None and new is None:return
    if old is None or new is None:raise ValueError('Unexpected history contract activation/removal')
    if after['height']==before['height']:
        prefix=after['blocks']
    else:
        if after.get('history_base')!=before['height']:
            raise ValueError('Historical block proof base missing')
        prefix=after.get('history_prefix_blocks',{})
    if prefix!=before['blocks']:
        _validate_startup_genesis(before,after,prefix,genesis_window)
    expected=_history_slots(old)
    headers=after.get('history_headers',{})
    tip=before.get('history_headers',{}).get(str(before['height']))
    if tip is None:raise ValueError('Missing trusted history tip')
    for number in range(before['height']+1,after['height']+1):
        header=headers.get(str(number))
        if header is None or header['parent']!=tip['hash']:
            raise ValueError('Missing or disconnected new block proof')
        expected[(number-1)%HISTORY_WINDOW]=int(header['parent'],16)
        tip=header
    if _history_slots(new)!=expected:
        raise ValueError('History system storage does not match block progression')


def process_identity(pid):
    if type(pid) is not int or pid <= 1:
        raise RuntimeError('Invalid storage-monitor PID')
    proc = Path('/proc') / str(pid)
    return {'pid': pid, 'start': (proc/'stat').read_text().rsplit(')',1)[1].split()[19],
            'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'uid': proc.stat().st_uid, 'exe': str((proc/'exe').resolve(strict=True)),
            'argv_sha256': hashlib.sha256((proc/'cmdline').read_bytes()).hexdigest()}


def canonical(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


class JsonStream:
    """Decode one array entry at a time; avoid loading a 400MB block list."""
    def __init__(self, stream):
        self.stream, self.buffer, self.eof = stream, "", False
        self.decoder = json.JSONDecoder(object_pairs_hook=_object,
                                       parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))

    def fill(self, size=65536):
        data = self.stream.read(size)
        self.buffer += data
        self.eof = not data

    def space(self):
        self.buffer = self.buffer.lstrip()
        while not self.buffer and not self.eof:
            self.fill()
            self.buffer = self.buffer.lstrip()

    def take(self, char):
        self.space()
        if not self.buffer.startswith(char):
            raise ValueError("Invalid or incomplete state JSON; expected " + char)
        self.buffer = self.buffer[len(char):]

    def peek(self):
        self.space()
        return self.buffer[:1]

    def value(self):
        self.space()
        while True:
            try:
                value, end = self.decoder.raw_decode(self.buffer)
                # A scalar at the buffer boundary might continue in the next chunk.
                if end == len(self.buffer) and not self.eof:
                    self.fill()
                    continue
                self.buffer = self.buffer[end:]
                return value
            except json.JSONDecodeError:
                if self.eof:
                    raise ValueError("Incomplete state JSON") from None
                # Large historical-state strings must not be reparsed every 64KB.
                self.fill(max(65536, len(self.buffer)))


def regular(path):
    path = Path(path)
    if path.is_symlink() or path.resolve() != path or not path.is_file():
        raise RuntimeError("Unsafe state file: " + str(path))
    return path


def summarize(path, history_from=None):
    """Validate complete JSON and retain continuity fingerprints, not private keys."""
    blocks = collections.Counter()
    values = {}
    proof_headers = {};tip_header=None;tip_count=0;bad_numbers=False;bad_proof=False
    prefix_blocks=collections.Counter()
    genesis=[]
    with regular(path).open(encoding="utf-8") as source:
        parser = JsonStream(source)
        parser.take("{")
        while parser.peek() != "}":
            key = parser.value()
            if not isinstance(key, str) or key in values:
                raise ValueError("Invalid or duplicate state key")
            parser.take(":")
            if key == "blocks":
                parser.take("[")
                while parser.peek() != "]":
                    block = parser.value()
                    if not isinstance(block, dict) or not isinstance(block.get("header"), dict):
                        raise ValueError("Invalid historical block")
                    fingerprint=canonical(block)
                    blocks[fingerprint] += 1
                    header=block['header']
                    try:
                        number=_quantity(header.get('number'))
                        if number==0:genesis.append(block)
                        if tip_header is None or number>_quantity(tip_header['number']):
                            tip_header=header;tip_count=1
                        elif number==_quantity(tip_header['number']):tip_count+=1
                        if history_from is not None:
                            if number<=history_from:prefix_blocks[fingerprint]+=1
                            if number>=history_from:
                                if number in proof_headers:bad_proof=True
                                proof_headers[number]=header
                    except (ValueError,TypeError):bad_numbers=True
                    if parser.peek() == "]":
                        break
                    parser.take(",")
                    if parser.peek() == "]":
                        raise ValueError("Trailing array comma")
                parser.take("]")
                values[key] = True
            elif key == 'historical_states':
                values[key] = {'sha256': canonical(parser.value())}
            else:
                values[key] = parser.value()
            if parser.peek() == "}":
                break
            parser.take(",")
            if parser.peek() == "}":
                raise ValueError("Trailing object comma")
        parser.take("}")
        if parser.peek():
            raise ValueError("Trailing data after state")
    required = {"block", "accounts", "best_block_number", "blocks", "transactions"}
    if not required.issubset(values):
        raise ValueError("Missing preserved-state fields")
    height = values["best_block_number"]
    if type(height) is not int or height < 0 or not isinstance(values["block"], dict):
        raise ValueError("Invalid block environment")
    accounts, transactions = values["accounts"], values["transactions"]
    if not isinstance(accounts, dict) or not isinstance(transactions, list):
        raise ValueError("Invalid accounts/transactions")
    txs = {}
    for tx in transactions:
        txid = tx["info"]["transaction_hash"]
        if not isinstance(txid, str) or txid in txs:
            raise ValueError("Invalid/duplicate transaction")
        txs[txid] = canonical(tx)
    contracts = {}
    for address, account in accounts.items():
        if not isinstance(account, dict):
            raise ValueError("Invalid account")
        if account.get("code") not in (None, "", "0x"):
            if not isinstance(account.get("storage"), dict):
                raise ValueError("Invalid contract storage")
            contracts[address] = {"code": account["code"], "storage": account["storage"]}
    history_headers={}
    if _history_account(contracts) is not None:
        if bad_numbers or bad_proof or tip_count!=1 or tip_header is None or _quantity(tip_header['number'])!=height:
            raise ValueError('Invalid or ambiguous history block numbers')
        proof_headers[height]=tip_header
        for number,header in proof_headers.items():
            history_headers[str(number)]={'hash':_header_hash(header),'parent':'0x'+_hex_bytes(header['parentHash'],32).hex()}
    return {"height": height, "blocks": blocks, "transactions": txs, "history_headers":history_headers,
            "history_base":history_from,"history_prefix_blocks":prefix_blocks,
            "contracts": contracts, "genesis":genesis,
            "semantic": canonical({**values, "blocks": sorted(blocks.items())})}


def _genesis_template(summary):
    """Require recorded empty genesis entries differing only in timestamp."""
    entries=summary.get('genesis')
    if not isinstance(entries,list) or not entries:
        raise ValueError('Preserved genesis is required for deterministic startup')
    templates=set()
    for block in entries:
        if (set(block)!={'header','transactions','ommers','withdrawals'}
                or block['transactions']!=[] or block['ommers']!=[]
                or block['withdrawals'] is not None):
            raise ValueError('Unsupported preserved genesis body')
        header=block['header']
        if _quantity(header['number'])!=0:
            raise ValueError('Invalid preserved genesis number')
        _header_hash(header)  # Validate complete, supported Ethereum header fields.
        _quantity(header['timestamp'])
        templates.add(canonical({k:v for k,v in header.items() if k!='timestamp'}))
    if len(templates)!=1:
        raise ValueError('Incompatible preserved genesis templates')
    return next(iter(templates))


def _validated_window(window):
    if (not isinstance(window,(list,tuple)) or len(window)!=2
            or any(type(v) is not int for v in window)
            or not 0 <= window[0] <= window[1] <= window[0]+300):
        raise ValueError('Missing or invalid owned startup window')
    return window


def _validate_startup_genesis(before,after,prefix,window):
    if window is None:raise ValueError('Historical block prefix changed without owned startup window')
    lower,upper=_validated_window(window)
    old=collections.Counter(before['blocks']);new=collections.Counter(prefix)
    extra=new-old
    if old-new or sum(extra.values())!=1:
        raise ValueError('Historical block prefix changed')
    fingerprint=next(iter(extra))
    if old[fingerprint]:raise ValueError('Duplicate historical block added')
    blocks=[b for b in after.get('genesis',[]) if canonical(b)==fingerprint]
    if len(blocks)!=1:raise ValueError('Added block is not unique genesis')
    block=blocks[0]
    if _genesis_template({'genesis':[block]})!=_genesis_template(before):
        raise ValueError('Generated genesis differs from preserved template')
    if not lower<=_quantity(block['header']['timestamp'])<=upper:
        raise ValueError('Generated genesis outside owned startup window')


def startup_window(root):
    """Read owned launch provenance; never adopt a foreign or reused process."""
    path=root/'.anvil-runtime/process.json'
    if not path.exists():return None
    record=json.loads(regular(path).read_text())
    window=record.get('genesis_window')
    if window is None:return None
    info=path.stat();expected=record['identity']
    if (info.st_uid!=os.getuid() or info.st_mode & 0o077
            or record.get('root')!=str(root) or expected.get('uid')!=os.getuid()
            or type(expected.get('pid')) is not int or expected['pid']<=1
            or expected.get('boot')!=Path('/proc/sys/kernel/random/boot_id').read_text().strip()):
        raise RuntimeError('Untrusted startup provenance')
    proc=Path('/proc',str(expected['pid']))
    if proc.exists():
        fields=(proc/'stat').read_text().rsplit(')',1)[1].split()
        if fields[0]=='Z':
            if fields[19]!=expected['start'] or proc.stat().st_uid!=expected['uid']:
                raise RuntimeError('Exited startup process identity changed')
        elif process_identity(expected['pid'])!=expected:
            raise RuntimeError('Startup process identity changed')
    return _validated_window(window)


def continuity(before, after, genesis_window=None):
    if after["height"] < before["height"]:
        raise ValueError("Checkpoint would roll back block height")
    if any(after["blocks"][h] < count for h, count in before["blocks"].items()):
        raise ValueError("Historical block removed or modified")
    if any(after["transactions"].get(tx) != value for tx, value in before["transactions"].items()):
        raise ValueError("Historical transaction/receipt removed or modified")
    _history_continuity(before, after, genesis_window)
    for address, contract in before["contracts"].items():
        new = after["contracts"].get(address, {})
        if new.get("code") != contract["code"]:
            raise ValueError("Historical contract code changed")
        if address.lower()==HISTORY_ADDRESS:
            continue  # Exact code, chain proof and every slot checked above.
        if any(new.get("storage", {}).get(k) != v for k, v in contract["storage"].items()):
            raise ValueError("Existing anchor contract storage changed")


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_json(path, value):
    if path.is_symlink() or path.parent.resolve() != path.parent:
        raise RuntimeError("Unsafe metadata path")
    fd, name = tempfile.mkstemp(prefix=".metadata-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as target:
            json.dump(value, target, sort_keys=True)
            target.flush()
            os.fsync(target.fileno())
        os.replace(name, path)
        fsync_dir(path.parent)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def stable_copy(source, directory):
    regular(source)
    if directory.resolve() != directory:
        raise RuntimeError("Unsafe checkpoint directory")
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    fd, name = tempfile.mkstemp(prefix=".anvil-checkpoint-", dir=directory)
    try:
        with os.fdopen(source_fd, "rb") as incoming, os.fdopen(fd, "wb") as outgoing:
            before = os.fstat(incoming.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise RuntimeError("Expected regular dump")
            shutil.copyfileobj(incoming, outgoing, 1024 * 1024)
            outgoing.flush()
            os.fsync(outgoing.fileno())
            after = os.fstat(incoming.fileno())
        fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if fields(before) != fields(after) or fields(after) != fields(source.stat(follow_symlinks=False)):
            raise RuntimeError("Dump changed during capture; retry later")
        return Path(name)
    except BaseException:
        os.unlink(name)
        raise


def promote(root):
    """Caller holds the launcher lock. Never replace checkpoint with partial data."""
    state = regular(root / "data/blockchain/anvil-state.json")
    runtime = root / ".anvil-runtime"
    working = regular(runtime / "working-state.json")
    previous = runtime / "previous-state.json"
    if previous.is_symlink() or (previous.exists() and not previous.is_file()):
        raise RuntimeError("Unsafe rolling previous checkpoint")
    required = max(STOP_RESERVE, 3 * max(state.stat().st_size, working.stat().st_size))
    if shutil.disk_usage(root).free < required:
        raise RuntimeError("Insufficient checkpoint staging reserve; last good state retained")
    stage = stable_copy(working, state.parent)
    backup = None
    try:
        before = summarize(state)
        after = summarize(stage, history_from=before['height'])
        continuity(before, after, startup_window(root))
        if before["semantic"] == after["semantic"]:
            return {"changed": False, "height": before["height"], "transactions": len(before["transactions"])}
        backup = stable_copy(state, runtime)
        os.replace(backup, previous)
        backup = None
        fsync_dir(runtime)
        os.chmod(stage, state.stat().st_mode & 0o777)
        os.replace(stage, state)
        fsync_dir(state.parent)
        return {"changed": True, "height": after["height"], "transactions": len(after["transactions"])}
    finally:
        for path in (stage, backup):
            if path is not None and path.exists():
                path.unlink()


def require_start_capacity(root):
    latch = root / '.anvil-runtime/capacity-stop.json'
    if latch.exists() or latch.is_symlink():
        raise RuntimeError('Critical-capacity stop retained; explicit recovery inspection required')
    if shutil.disk_usage(root).free < START_RESERVE:
        raise RuntimeError("Need at least 8GiB free before Anvil startup; no service changed")


def require_scan_capacity(root):
    latch = root / '.anvil-runtime/capacity-stop.json'
    if latch.exists() or latch.is_symlink():
        raise RuntimeError('Critical-capacity stop is latched; new writes are blocked')
    if shutil.disk_usage(root).free < SCAN_RESERVE:
        raise RuntimeError("Need at least 5GiB free before admitting a scan")
    runtime = root / ".anvil-runtime"
    status = json.loads(regular(runtime / "storage-status.json").read_text())
    record = json.loads(regular(runtime / "process.json").read_text())
    if (status.get("identity") != record.get("identity") or not status.get("admit_scans")
            or not 0 <= time.time() - status.get("updated_epoch", 0) <= MAX_HEARTBEAT_AGE):
        raise RuntimeError("Anvil storage guard is stale or blocking scan admission")
    for key in ('identity', 'guard_identity'):
        expected = record[key]
        if process_identity(expected['pid']) != expected:
            raise RuntimeError('Anvil or storage monitor ownership changed; scan blocked')


@contextlib.contextmanager
def private_lock(root, directory, name, *, exclusive):
    path = root / directory
    if path.resolve() != path or path.is_symlink():
        raise RuntimeError('Unsafe coordination directory')
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError('Coordination directory must be private and owned')
    fd = os.open(path / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise RuntimeError('Unsafe coordination lock')
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        yield fd
    finally:
        # Inherited CLI descriptors keep their shared lease until the child exits.
        os.close(fd)


@contextlib.contextmanager
def writer_lease(root):
    # Check again after acquiring: a critical stop may latch between the checks.
    require_scan_capacity(root)
    with private_lock(root, '.anvil-runtime', 'writers.lock', exclusive=False) as fd:
        require_scan_capacity(root)
        yield fd


@contextlib.contextmanager
def maintenance_lease(root):
    # Same ordering as the managed CLI: operation, writers, launcher.
    with private_lock(root, '.semi-control', 'operation.lock', exclusive=True):
        legacy = root / 'runtime/semi-all.pid'
        if legacy.exists() or legacy.is_symlink():
            value = regular(legacy).read_text().strip()
            if not value.isdecimal() or int(value) <= 1 or Path('/proc', value).exists():
                raise RuntimeError('Unverified legacy work may be active; shutdown deferred')
        with private_lock(root, '.anvil-runtime', 'writers.lock', exclusive=True):
            with private_lock(root, '.anvil-runtime', 'lock', exclusive=True):
                yield


def critical_reserve(root):
    sizes = [regular(root / name).stat().st_size for name in
             ('data/blockchain/anvil-state.json', '.anvil-runtime/working-state.json')]
    largest = max(sizes)
    # Trigger above the promotion floor, leaving one dump's worth of headroom.
    return max(STOP_RESERVE, 3 * largest) + largest
