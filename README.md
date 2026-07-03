# Merkle Tree in Python to Verify Ethereum Transactions

This project implements a simple Merkle tree from scratch in Python and demonstrates how it can be used to verify transaction inclusion in an Ethereum block.

## Features
- Build a binary Merkle tree from arbitrary byte strings.
- Generate Merkle proofs for leaves.
- Verify proofs without the full tree.
- Fetch a real Ethereum block from a JSON-RPC endpoint.
- Reconstruct a simplified transaction root and verify inclusion for a transaction.

## Setup

### Prerequisites
- Python 3.11+
- pip

### Install dependencies
```bash
pip install -r requirements.txt
```

### Environment variables
Create a `.env` file based on `.env.example` and provide an Ethereum RPC URL.

```bash
cp .env.example .env
```

The `.env.example` contains two keys:
- `RPC_URL` — your Ethereum JSON-RPC endpoint (Alchemy / Infura / other).
- `USE_RLP` — set to `1` to attempt RLP+Keccak transaction hashing (Extension A). By default the project uses a simplified SHA-256-of-tx-hash approach which does not require additional native build dependencies.

Important: enabling `USE_RLP=1` requires the `rlp` and `pysha3` packages. On Windows these packages may require native build tools (Visual C++ Build Tools and Rust toolchain) to compile wheels. If installation fails, keep `USE_RLP=0` and the simplified path will be used.

## Run the scripts

### Part 1: Tree logic and tests
```bash
pytest -q
```

### Part 2: Fetch a block
```bash
python part2_fetch.py
```

### Part 3: Reconstruct and verify inclusion
```bash
python part3_verify.py
```

To run with RLP+Keccak hashing enabled (after installing dependencies successfully):

PowerShell:
```powershell
$env:USE_RLP = "1"
python part3_verify.py
```

Command Prompt (cmd.exe):
```cmd
set USE_RLP=1
python part3_verify.py
```

## Docker
Build and run the project with Docker:
```bash
docker compose up --build
```
