import hashlib

from part1_tree import MerkleTree, verify_proof


def test_merkle_proof_verifies_and_detects_tampering():
    items = [b"alice", b"bob", b"carol", b"dave"]
    tree = MerkleTree(items)

    proof = tree.get_proof(2)

    assert verify_proof(b"carol", proof, tree.root)
    assert not verify_proof(b"mallory", proof, tree.root)

    tampered_proof = [dict(item) for item in proof]
    tampered_proof[0]["hash"] = b"\x00" * 32
    assert not verify_proof(b"carol", tampered_proof, tree.root)


def test_odd_leaf_count_is_supported():
    items = [b"one", b"two", b"three"]
    tree = MerkleTree(items)

    assert len(tree.root) == 32
    assert verify_proof(b"three", tree.get_proof(2), tree.root)


def test_root_is_sha256_digest_length():
    tree = MerkleTree([b"a", b"b", b"c", b"d"])
    assert isinstance(tree.root, bytes)
    assert len(tree.root) == hashlib.sha256().digest_size


def test_deeper_odd_leaf_count_is_supported():
    items = [b"one", b"two", b"three", b"four", b"five"]
    tree = MerkleTree(items)

    assert len(tree.root) == 32
    assert verify_proof(b"five", tree.get_proof(4), tree.root)
