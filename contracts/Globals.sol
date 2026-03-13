
pragma solidity ^0.8.0;
pragma abicoder v2; // Enable structs as function parameters

/// @dev The scalar field size of the BN254 curve used in SNARKs.
uint256 constant SNARK_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

/// @title G1 Point
/// @notice Represents a point on the BN254 G1 group in affine coordinates.
struct G1Point {
    uint256 x; // X coordinate
    uint256 y; // Y coordinate
}

/// @title G2 Point
/// @notice Represents a point on the BN254 G2 group in affine coordinates.
struct G2Point {
    uint256[2] x; // X coordinate (two components)
    uint256[2] y; // Y coordinate (two components)
}

/// @title Verifying Key
/// @notice Contains all parameters needed to verify a Groth16 proof.
struct VerifyingKey {
    G1Point alpha1;      // ¦Á in G1
    G2Point beta2;       // ¦Â in G2
    G2Point gamma2;      // ¦Ã in G2
    G2Point delta2;      // ¦Ä in G2
    G1Point[] ic;        // ¦Ã_ABC input commitment vector
}

/// @title SNARK Proof
/// @notice Represents a Groth16 zero-knowledge proof.
struct SnarkProof {
    G1Point a; // A in G1
    G2Point b; // B in G2
    G1Point c; // C in G1
}

/// @title Ownership Transaction
/// @notice Contains all data required to verify an NFT ownership transfer.
struct OwnershipTransaction {
    SnarkProof proof;      // Zero-knowledge proof
    uint treeNumber;       // Merkle tree number used
    uint256 message;       // Auxiliary message (for cross-transaction validation)
    uint256 merkleRoot;    // Merkle root at transaction time
    uint256 commitment;    // New output commitment
    uint256 nullifier;     // Input nullifier (anti-double-spend)
}

/// @title JoinSplit Transaction
/// @notice Contains all data required to verify a value transfer.
struct JoinSplitTransaction {
    SnarkProof proof;       // Zero-knowledge proof
    uint256 treeNumber;     // Merkle tree number used
    uint256 message;        // Auxiliary message (for cross-transaction validation)
    uint256 merkleRoot;     // Merkle root at transaction time
    uint256[2] commitments; // Array of new output commitments
    uint256[2] nullifiers;  // Array of input nullifiers (anti-double-spend)
}