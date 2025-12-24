import hashlib, json
from datetime import datetime, timezone
from server_storage import safe_save_json

POW_DIFFICULTY = 2

def compute_block_hash(block):
    b = dict(block)
    b.pop("hash", None)
    return hashlib.sha256(json.dumps(b, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def mine_block(block):
    prefix = "0" * POW_DIFFICULTY
    nonce = 0
    while True:
        block["nonce"] = nonce
        h = compute_block_hash(block)
        if h.startswith(prefix):
            block["hash"] = h
            return block
        nonce += 1

def add_block(blockchain, data_obj, ledger_file):
    prev = blockchain[-1]
    new_block = {
        "index": prev["index"] + 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "data": data_obj,
        "prev_hash": prev["hash"],
        "nonce": 0,
        "hash": ""
    }
    mined = mine_block(new_block)
    blockchain.append(mined)
    safe_save_json(ledger_file, blockchain)
    return mined

def validate_chain(blockchain):
    for i in range(1, len(blockchain)):
        if blockchain[i]["prev_hash"] != blockchain[i-1]["hash"]: return False
        if compute_block_hash(blockchain[i]) != blockchain[i]["hash"]: return False
    return True