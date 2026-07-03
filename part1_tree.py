import hashlib
from dataclasses import dataclass
from typing import List, Optional


def sha256_pair(left: bytes, right: bytes) -> bytes:
    """Hash two child digests together to produce a parent node hash."""
    return hashlib.sha256(left + right).digest()


@dataclass
class MerkleNode:
    hash: bytes
    left: Optional["MerkleNode"] = None
    right: Optional["MerkleNode"] = None


class MerkleTree:
    def __init__(self, leaves: List[bytes]):
        """
        Build a Merkle tree from a list of raw data items.
        Each item is hashed to form a leaf node.
        If the number of leaves is odd, duplicate the last leaf (standard convention).
        """
        self.leaves = list(leaves)
        self._root = self._build(self._prepare_nodes())

    def _prepare_nodes(self) -> List[MerkleNode]:
        nodes = [MerkleNode(hashlib.sha256(leaf).digest()) for leaf in self.leaves]
        if len(nodes) % 2 == 1:
            nodes.append(nodes[-1])
        return nodes

    def _build(self, nodes: List[MerkleNode]) -> MerkleNode:
        """
        Recursively pair up nodes and hash each pair until one root remains.
        """
        if len(nodes) == 1:
            return nodes[0]

        if len(nodes) % 2 == 1:
            nodes = nodes + [nodes[-1]]

        parent_nodes: List[MerkleNode] = []
        for i in range(0, len(nodes), 2):
            left = nodes[i]
            right = nodes[i + 1]
            parent_hash = sha256_pair(left.hash, right.hash)
            parent = MerkleNode(hash=parent_hash, left=left, right=right)
            parent_nodes.append(parent)

        return self._build(parent_nodes)

    @property
    def root(self) -> bytes:
        """Return the Merkle root hash."""
        return self._root.hash

    def get_proof(self, index: int) -> List[dict]:
        """
        Generate a Merkle proof for the leaf at the given index.
        Returns a list of {"hash": bytes, "position": "left" | "right"} dicts,
        ordered from leaf-level sibling up to the child of the root.
        """
        if index < 0 or index >= len(self.leaves):
            raise IndexError("leaf index out of range")

        current_nodes = [MerkleNode(hashlib.sha256(leaf).digest()) for leaf in self.leaves]
        if len(current_nodes) % 2 == 1:
            current_nodes.append(current_nodes[-1])

        proof: List[dict] = []
        current_index = index

        while len(current_nodes) > 1:
            if len(current_nodes) % 2 == 1:
                current_nodes = current_nodes + [current_nodes[-1]]

            sibling_index = current_index + 1 if current_index % 2 == 0 else current_index - 1
            if sibling_index >= len(current_nodes):
                sibling_index = current_index - 1

            sibling = current_nodes[sibling_index]
            if current_index % 2 == 0:
                proof.append({"hash": sibling.hash, "position": "right"})
            else:
                proof.append({"hash": sibling.hash, "position": "left"})

            next_nodes: List[MerkleNode] = []
            for i in range(0, len(current_nodes), 2):
                left = current_nodes[i]
                right = current_nodes[i + 1]
                next_nodes.append(MerkleNode(hash=sha256_pair(left.hash, right.hash)))

            current_nodes = next_nodes
            current_index //= 2

        return proof


def verify_proof(leaf_data: bytes, proof: List[dict], expected_root: bytes) -> bool:
    """
    Verify a Merkle proof without access to the full tree.
    Hash the leaf, then iteratively combine with each sibling hash in the proof.
    Return True if the recomputed root matches expected_root.
    """
    current_hash = hashlib.sha256(leaf_data).digest()
    for item in proof:
        sibling_hash = item["hash"]
        if item["position"] == "right":
            current_hash = sha256_pair(current_hash, sibling_hash)
        else:
            current_hash = sha256_pair(sibling_hash, current_hash)

    return current_hash == expected_root
