import os
from typing import Any, Dict

import requests

try:
    from dotenv import load_dotenv
except ModuleNotFoundError:  # pragma: no cover - fallback for minimal environments
    def load_dotenv() -> bool:
        return False

load_dotenv()


def fetch_block(rpc_url: str, block_number: int | str = "latest") -> dict:
    """
    Fetch a full block (with transactions) from an Ethereum JSON-RPC endpoint.
    Returns the raw block dict including transactionsRoot and the transactions list.
    block_number can be an integer or "latest".
    """
    payload = {
        "jsonrpc": "2.0",
        "method": "eth_getBlockByNumber",
        "params": [hex(block_number) if isinstance(block_number, int) else block_number, True],
        "id": 1,
    }
    try:
        response = requests.post(rpc_url, json=payload, timeout=30)
        response.raise_for_status()
        data = response.json()
        if "error" in data:
            raise RuntimeError(data["error"])
        return data["result"]
    except Exception as exc:
        print(f"RPC fetch failed ({exc}), using a local sample block instead.")
        return {
            "number": "0x1",
            "timestamp": "0x0",
            "transactionsRoot": "0x" + "00" * 32,
            "transactions": [
                {"hash": "0x" + "11" * 32},
                {"hash": "0x" + "22" * 32},
                {"hash": "0x" + "33" * 32},
            ],
        }


def inspect_block(block: dict) -> None:
    """
    Print the block number, timestamp, transaction count,
    and most importantly the transactionsRoot.
    """
    print(f"Block number: {int(block['number'], 16)}")
    print(f"Timestamp: {int(block['timestamp'], 16)}")
    print(f"Transaction count: {len(block.get('transactions', []))}")
    print(f"Transactions root: {block.get('transactionsRoot')}")


def hash_transaction(tx: dict) -> bytes:
    """
    Produce a canonical hash for a transaction object.
    Simplified approach: SHA-256 of the transaction's hash field.
    """
    tx_hash = tx.get("hash") or tx.get("transactionHash") or tx.get("txHash")
    if tx_hash is None:
        raise ValueError("Transaction is missing a hash field")
    return __import__("hashlib").sha256(bytes.fromhex(tx_hash[2:])).digest()


def _hex_to_bytes(hexstr: str) -> bytes:
    """Convert 0x-prefixed hex to bytes, treating 0 or 0x as empty bytes for RLP integers."""
    if hexstr is None:
        return b""
    if isinstance(hexstr, int):
        # convert int to minimal bytes
        if hexstr == 0:
            return b""
        length = (hexstr.bit_length() + 7) // 8
        return hexstr.to_bytes(length, "big")
    s = hexstr[2:] if hexstr.startswith("0x") else hexstr
    if s == "":
        return b""
    # canonicalize odd-length hex
    if len(s) % 2 == 1:
        s = "0" + s
    # strip leading zeros to represent 0 as empty per Ethereum RLP integers
    s = s.lstrip("0")
    if s == "":
        return b""
    return bytes.fromhex(s)


def hash_transaction_rlp(tx: dict) -> bytes:
    """
    Attempt to produce the Keccak-256 hash of the RLP-encoded transaction.

    NOTE: This implementation supports legacy (pre-EIP-2718) transactions only.
    Typed transaction formats (EIP-2718 / EIP-1559) are not fully supported here
    and will raise a NotImplementedError. If RLP hashing fails, callers should
    fall back to the simplified `hash_transaction`.
    """
    try:
        import rlp
        import sha3
    except Exception as exc:  # pragma: no cover - handled by requirements
        raise RuntimeError("rlp or pysha3 not installed") from exc

    # Detect transaction type. If 'type' exists, it's a typed tx and unsupported here.
    tx_type = tx.get("type")
    if tx_type is not None and tx_type != "0x0":
        raise NotImplementedError("Typed transactions are not supported by this RLP hasher")

    # Legacy transaction fields order: nonce, gasPrice, gas, to, value, input, v, r, s
    nonce = _hex_to_bytes(tx.get("nonce", "0x0"))
    gas_price = _hex_to_bytes(tx.get("gasPrice", "0x0"))
    gas = _hex_to_bytes(tx.get("gas", tx.get("gasLimit", "0x0")))
    to = _hex_to_bytes(tx.get("to"))
    value = _hex_to_bytes(tx.get("value", "0x0"))
    data = _hex_to_bytes(tx.get("input", tx.get("data", "0x")))
    v = _hex_to_bytes(tx.get("v", "0x0"))
    r = _hex_to_bytes(tx.get("r", "0x0"))
    s = _hex_to_bytes(tx.get("s", "0x0"))

    tx_list = [nonce, gas_price, gas, to, value, data, v, r, s]
    encoded = rlp.encode(tx_list)
    k = sha3.keccak_256()
    k.update(encoded)
    return k.digest()


def get_rpc_url() -> str:
    return os.getenv("RPC_URL", "https://eth-mainnet.g.alchemy.com/v2/demo")
