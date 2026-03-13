
pragma solidity ^0.8.0;
pragma abicoder v2; // Enable struct parameter support

import {G1Point, G2Point, VerifyingKey, SnarkProof, SNARK_SCALAR_FIELD} from "./Globals.sol";

/// @title Zero-Knowledge Proof Cryptographic Primitives Library
/// @notice Implements elliptic curve operations and Groth16 proof verification.
library Snark {
    // BN254 elliptic curve parameters ======================================================

    /// @notice Prime field characteristic of the elliptic curve base field.
    uint256 private constant PRIME_Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @notice Number of elements in the pairing input.
    uint256 private constant PAIRING_INPUT_SIZE = 24;

    /// @notice Byte size of the pairing input (PAIRING_INPUT_SIZE * 32).
    uint256 private constant PAIRING_INPUT_WIDTH = 768;

    // Elliptic curve operations ============================================================

    /// @notice Computes the negation (inverse) of a G1 point.
    /// @dev Checks if the point is on the curve, then calculates -y mod PRIME_Q.
    /// @param p The G1 point to negate.
    /// @return The negated G1 point.
    function negate(G1Point memory p) internal pure returns (G1Point memory) {
        // Handle point at infinity
        if (p.x == 0 && p.y == 0) return G1Point(0, 0);

        // Verify the point lies on the curve: y? = x? + 3
        uint256 rh = mulmod(p.x, p.x, PRIME_Q);
        rh = mulmod(rh, p.x, PRIME_Q);
        rh = addmod(rh, 3, PRIME_Q);
        uint256 lh = mulmod(p.y, p.y, PRIME_Q);
        require(lh == rh, "Snark: Point not on curve");

        // Compute negative: -y mod PRIME_Q
        return G1Point(p.x, PRIME_Q - (p.y % PRIME_Q));
    }

    /// @notice Adds two G1 points.
    /// @dev Uses the elliptic curve point addition precompile (address 0x06).
    /// @param p1 First G1 point.
    /// @param p2 Second G1 point.
    /// @return The sum of the two points.
    function add(G1Point memory p1, G1Point memory p2)
        internal
        view
        returns (G1Point memory)
    {
        uint256[4] memory input;
        input[0] = p1.x;
        input[1] = p1.y;
        input[2] = p2.x;
        input[3] = p2.y;

        bool success;
        G1Point memory result;

        // Call the precompile for point addition
        assembly {
            success := staticcall(
                sub(gas(), 2000), // Reserve 2000 gas
                6,                // Precompile address: 0x06
                input,            // Input pointer
                0x80,             // Input size: 4 * 32 = 128 bytes
                result,           // Output pointer
                0x40              // Output size: 64 bytes
            )
        }

        require(success, "Pairing: Add Failed");
        return result;
    }

    /// @notice Performs scalar multiplication of a G1 point.
    /// @dev Uses the elliptic curve scalar multiplication precompile (address 0x07).
    /// @param p The G1 point.
    /// @param s The scalar multiplier.
    /// @return r The resulting G1 point (s * p).
    function scalarMul(G1Point memory p, uint256 s)
        internal
        view
        returns (G1Point memory r)
    {
        uint256[3] memory input;
        input[0] = p.x;
        input[1] = p.y;
        input[2] = s; // Scalar multiplier
        bool success;

        // Call the precompile for scalar multiplication
        assembly {
            success := staticcall(
                sub(gas(), 2000), // Reserve 2000 gas
                7,                // Precompile address: 0x07
                input,            // Input pointer
                0x60,             // Input size: 3 * 32 = 96 bytes
                r,                // Output pointer
                0x40              // Output size: 64 bytes
            )
        }
        require(success, "Pairing: Scalar Multiplication Failed");
    }

    // Bilinear pairing =============================================================

    /// @notice Verifies a bilinear pairing equation.
    /// @dev Uses the elliptic curve pairing precompile (address 0x08).
    /// @return True if e(a1,a2)¡¤e(b1,b2)¡¤e(c1,c2)¡¤e(d1,d2) == 1, false otherwise.
    function pairing(
        G1Point memory _a1,
        G2Point memory _a2,
        G1Point memory _b1,
        G2Point memory _b2,
        G1Point memory _c1,
        G2Point memory _c2,
        G1Point memory _d1,
        G2Point memory _d2
    ) internal view returns (bool) {
        // Prepare pairing input (24 elements)
        uint256[PAIRING_INPUT_SIZE] memory input = [
            _a1.x, _a1.y,
            _a2.x[0], _a2.x[1], _a2.y[0], _a2.y[1],
            _b1.x, _b1.y,
            _b2.x[0], _b2.x[1], _b2.y[0], _b2.y[1],
            _c1.x, _c1.y,
            _c2.x[0], _c2.x[1], _c2.y[0], _c2.y[1],
            _d1.x, _d1.y,
            _d2.x[0], _d2.x[1], _d2.y[0], _d2.y[1]
        ];

        uint256[1] memory out; // Output buffer
        bool success;

        // Call the precompile for pairing verification
        assembly {
            success := staticcall(
                sub(gas(), 2000),     // Reserve 2000 gas
                8,                    // Precompile address: 0x08
                input,                // Input pointer
                PAIRING_INPUT_WIDTH,  // Input size: 768 bytes
                out,                  // Output pointer
                0x20                   // Output size: 32 bytes
            )
        }

        require(success, "Pairing: Pairing Verification Failed");
        return out[0] != 0; // Returns 1 if successful, 0 otherwise
    }

    // Groth16 proof verification ========================================================

    /// @notice Verifies a Groth16 zero-knowledge proof.
    /// @dev Implements the Groth16 verification algorithm.
    /// @param _vk The verifying key.
    /// @param _proof The SNARK proof.
    /// @param _input Array of public inputs.
    /// @return True if the proof is valid, false otherwise.
    function verify(
        VerifyingKey memory _vk,
        SnarkProof memory _proof,
        uint256[] memory _input
    ) internal view returns (bool) {
        // Verify input length matches verifying key
        require(_input.length + 1 == _vk.ic.length, "verifier-bad-input");

        // Compute input linear combination: vkX = ic[0] + ¦²(input[i] * ic[i+1])
        G1Point memory vkX = G1Point(0, 0);
        for (uint256 i = 0; i < _input.length; i++) {
            // Ensure inputs are within the scalar field
            require(
                _input[i] < SNARK_SCALAR_FIELD,
                "verifier-gte-snark-scalar-field"
            );
            // Accumulate: vkX += input[i] * ic[i+1]
            vkX = add(vkX, scalarMul(_vk.ic[i + 1], _input[i]));
        }
        vkX = add(vkX, _vk.ic[0]); // Add constant term ic[0]

        // Verify pairing equation:
        // e(-A, B) * e(¦Á, ¦Â) * e(vkX, ¦Ã) * e(C, ¦Ä) == 1
        return pairing(
            negate(_proof.a), // -A
            _proof.b,         // B
            _vk.alpha1,       // ¦Á
            _vk.beta2,        // ¦Â
            vkX,              // Input linear combination
            _vk.gamma2,       // ¦Ã
            _proof.c,         // C
            _vk.delta2        // ¦Ä
        );
    }
}