from part1_tree import MerkleTree, verify_proof
from part2_fetch import fetch_block, get_rpc_url, hash_transaction, inspect_block
from part2_fetch import hash_transaction_rlp
import os


def reconstruct_transactions_root(transactions: list[dict]) -> bytes:
    """
    Hash each transaction, build a MerkleTree over the resulting leaf hashes,
    and return the computed root.
    """
    leaf_hashes = [hash_transaction(tx) for tx in transactions]
    tree = MerkleTree(leaf_hashes)
    return tree.root


def reconstruct_transactions_root_rlp(transactions: list[dict]) -> bytes:
    """
    Use RLP+Keccak hashing (where possible) to compute the transaction root.

    Falls back to simplified hashing for transactions that cannot be RLP-encoded
    by our helper; callers should ensure the environment has `rlp` and `pysha3`.
    """
    leaf_hashes = []
    for tx in transactions:
        try:
            leaf_hashes.append(hash_transaction_rlp(tx))
        except NotImplementedError:
            # fallback to simplified hash for unsupported typed txs
            leaf_hashes.append(hash_transaction(tx))
    tree = MerkleTree(leaf_hashes)
    return tree.root


def prove_transaction_inclusion(block: dict, tx_index: int) -> None:
    """
    1. Reconstruct the Merkle tree over all transactions in the block.
    2. Generate a proof for the transaction at tx_index.
    3. Verify the proof against the reconstructed root.
    4. Print the proof path and demonstrate tampering breaks verification.
    """
    transactions = block.get("transactions", [])
    if tx_index < 0 or tx_index >= len(transactions):
        raise IndexError("transaction index out of range")

    leaf_hashes = [hash_transaction(tx) for tx in transactions]
    tree = MerkleTree(leaf_hashes)
    proof = tree.get_proof(tx_index)
    leaf_data = leaf_hashes[tx_index]

    print(f"Reconstructed root: {tree.root.hex()}")
    print(f"Header root: {block.get('transactionsRoot')}")
    print(f"Proof length: {len(proof)}")
    print("Proof path:")
    for item in proof:
        print(f"  {item['position']}: {item['hash'].hex()}")

    verified = verify_proof(leaf_data, proof, tree.root)
    print(f"Proof verification: {verified}")

    tampered_proof = [dict(item) for item in proof]
    tampered_proof[0]["hash"] = b"\x00" * 32
    print(f"Tampered proof verification: {verify_proof(leaf_data, tampered_proof, tree.root)}")


def main() -> None:
    rpc_url = get_rpc_url()
    block = fetch_block(rpc_url, "latest")
    inspect_block(block)
    use_rlp = os.getenv("USE_RLP", "0") in ("1", "true", "True")
    if use_rlp:
        try:
            reconstructed_root = reconstruct_transactions_root_rlp(block.get("transactions", []))
            print("Reconstructed root (RLP+Keccak):", reconstructed_root.hex())
        except Exception as exc:
            print("RLP reconstruction failed:", exc)
            reconstructed_root = reconstruct_transactions_root(block.get("transactions", []))
            print(f"Reconstructed root (simplified): {reconstructed_root.hex()}")
    else:
        reconstructed_root = reconstruct_transactions_root(block.get("transactions", []))
        print(f"Reconstructed root (simplified): {reconstructed_root.hex()}")
    proven_index = 0
    if len(block.get("transactions", [])) > 1:
        proven_index = 1
    prove_transaction_inclusion(block, proven_index)


if __name__ == "__main__":
    main()
