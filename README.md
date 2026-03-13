# PAEP - Privacy Asset Exchange Protocol

PAEP is a privacy-preserving asset management system built on Ethereum. It allows users to deposit, withdraw, and swap ETH, ERC-721, and ERC-1155 tokens **anonymously** using two zk-SNARK circuits (`JoinSplit` and `Ownership`).

This project is extended from the [Aegis](https://github.com/HSG88/Aegis) codebase.

---

## Quick Start

1. **Install dependencies**  
- Install [Node.js](https://nodejs.org/en/)
- Install [Circom 2](https://docs.circom.io/getting-started/installation/)
-   ```bash
   npm install
   ```

2. **Build zk-SNARK artifacts**  
   ```bash
   npm run build:circuits
   ```
   > If the `powersOfTau28_hez_final_20.ptau` download fails, manually download it from [this link](https://www.npmjs.com/package/@pcd/snarkjs?activeTab=readme) and place it in the `build/` directory.

3. **Run tests**  
   ```bash
   npx hardhat test
   ```
   
The test file test/1_PAEA.test.js covers:
 - Deposit of ERC-721, ERC-1155, and ETH.
 - Private swaps between different asset types.
 - Batch payments (splitting a note into multiple outputs).
 - Withdrawals to external addresses.

---

## Configuration

- **Merkle tree depth**  
  Update `TREE_DEPTH` in `contracts/Commitments.sol`, the last parameter in `circuits/*.circom`, and `test/1_PAEA.test.js`, then rebuild.

- **Measure circuit constraints**  
  ```bash
  cd build
  npx snarkjs r1cs info JoinSplit.r1cs
  ```

---

## Remarks

- The circuits use Poseidon hash; the Solidity libraries are auto-generated during testing.
- For production, a trusted setup ceremony must replace the dummy setup.
- The `sort` public input distinguishes asset classes (e.g., ETH = 0, ERC-721 = token UID).
- Dummy notes (`value = 0`) skip Merkle proof verification.

---
