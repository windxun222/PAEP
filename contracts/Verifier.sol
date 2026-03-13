
pragma solidity ^0.8.0;
pragma abicoder v2; // Enable struct parameter support

// Import global definitions and cryptography library
import {SnarkProof, G1Point, VerifyingKey, OwnershipTransaction, JoinSplitTransaction, SNARK_SCALAR_FIELD} from "./Globals.sol";
import {Snark} from "./Snark.sol"; // Zero-knowledge proof verification library

/// @title Zero-Knowledge Proof Verifier Contract
/// @notice Implements proof verification logic for two types of private transactions.
contract Verifier {
    // State variables ==============================================================

    /// @notice Stores the verifying keys for two circuits.
    /// @dev Index 0 is for JoinSplit transactions (value transfer),
    ///      index 1 is for Ownership transactions (NFT transfer).
    VerifyingKey[2] internal vKeys;

    // Initialization ============================================================

    /// @notice Initializes the verifying keys.
    /// @dev Takes an array of two verifying keys and performs a deep copy into storage.
    /// @param _vKeys Array containing the two verifying keys.
    function initializeVerifier(VerifyingKey[2] calldata _vKeys) internal {
        for (uint256 i = 0; i < _vKeys.length; i++) {
            // Copy alpha1 (G1 point)
            vKeys[i].alpha1.x = _vKeys[i].alpha1.x;
            vKeys[i].alpha1.y = _vKeys[i].alpha1.y;

            // Copy beta2, gamma2, delta2 (G2 points)
            for (uint256 j = 0; j < 2; j++) {
                // Beta
                vKeys[i].beta2.x[j] = _vKeys[i].beta2.x[j];
                vKeys[i].beta2.y[j] = _vKeys[i].beta2.y[j];
                // Gamma
                vKeys[i].gamma2.x[j] = _vKeys[i].gamma2.x[j];
                vKeys[i].gamma2.y[j] = _vKeys[i].gamma2.y[j];
                // Delta
                vKeys[i].delta2.x[j] = _vKeys[i].delta2.x[j];
                vKeys[i].delta2.y[j] = _vKeys[i].delta2.y[j];
            }

            // Copy the input commitment vector (ic)
            for (uint8 j = 0; j < _vKeys[i].ic.length; j++) {
                vKeys[i].ic.push(G1Point(_vKeys[i].ic[j].x, _vKeys[i].ic[j].y));
            }
        }
    }

    // Verification functions ==============================================================

    /// @notice Verifies a JoinSplit transaction proof (value transfer).
    /// @dev Validates a proof with two inputs and two outputs.
    /// @param _tx The JoinSplit transaction struct.
    /// @return True if the proof is valid.
    function verifyJoinSplitProof(
        JoinSplitTransaction calldata _tx
    ) public view returns (bool) {
        // Prepare the public inputs array (6 elements)
        uint256[] memory inputs = new uint256[](6);
        inputs[0] = _tx.message;        // Auxiliary message
        inputs[1] = _tx.merkleRoot;     // Merkle root
        inputs[2] = _tx.nullifiers[0];  // First nullifier
        inputs[3] = _tx.nullifiers[1];  // Second nullifier
        inputs[4] = _tx.commitments[0]; // First new commitment
        inputs[5] = _tx.commitments[1]; // Second new commitment

        // Verify proof using the first verifying key
        return Snark.verify(vKeys[0], _tx.proof, inputs);
    }

    /// @notice Verifies an Ownership transaction proof (NFT transfer).
    /// @dev Validates a proof with one input and one output.
    /// @param _tx The Ownership transaction struct.
    /// @return True if the proof is valid.
    function verifyOwnershipProof(
        OwnershipTransaction calldata _tx
    ) public view returns (bool) {
        // Prepare the public inputs array (4 elements)
        uint256[] memory inputs = new uint256[](4);
        inputs[0] = _tx.message;      // Auxiliary message
        inputs[1] = _tx.merkleRoot;   // Merkle root
        inputs[2] = _tx.nullifier;    // Nullifier
        inputs[3] = _tx.commitment;   // New commitment

        // Verify proof using the second verifying key
        return Snark.verify(vKeys[1], _tx.proof, inputs);
    }
}