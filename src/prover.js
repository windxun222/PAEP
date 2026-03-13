/* eslint-disable no-plusplus */ // Disable ESLint check for ++ operator
const snarkjs = require('snarkjs'); // SnarkJS library for zero-knowledge proof operations
const utils = require('./utils'); // Custom utility module

// Predefined proving key (zKey) file paths
const pKeys = {
  js: './build/JoinSplit.zkey', // zKey for JoinSplit circuit
  own: './build/Ownership.zkey', // zKey for Ownership circuit
};

// Predefined WASM file paths (circuit implementations)
const wasm = {
  js: './build/JoinSplit.wasm', // WASM for JoinSplit circuit
  own: './build/Ownership.wasm', // WASM for Ownership circuit
};

/**
 * Formats a raw proof into a structure compatible with Solidity verifiers.
 * @param {Object} proof - Raw proof object from snarkjs.
 * @returns {Object} Formatted proof with a, b, c fields.
 */
function formatProof(proof) {
  return {
    a: proof.pi_a.slice(0, 2), // G1 point coordinates (x, y)
    b: proof.pi_b.map((x) => x.reverse()).slice(0, 2), // Reversed G2 point coordinates
    c: proof.pi_c.slice(0, 2), // G1 point coordinates (x, y)
  };
}

/**
 * Selects the appropriate circuit artifacts based on the circuit type.
 * @param {boolean} isJoinSplit - True for JoinSplit circuit, false for Ownership.
 * @returns {Object} Object containing wasm and proving key paths.
 */
function chooseArtifacts(isJoinSplit) {
  return isJoinSplit
    ? { ws: wasm.js, pk: pKeys.js }
    : { ws: wasm.own, pk: pKeys.own };
}

/**
 * Generates a zero-knowledge proof for either JoinSplit or Ownership circuit.
 * @param {bigint} message - Auxiliary message (e.g., transaction identifier).
 * @param {bigint[]} valuesIn - Array of input note values.
 * @param {Object[]} keysIn - Array of input note key objects.
 * @param {bigint[]} valuesOut - Array of output note values.
 * @param {Object[]} keysOut - Array of output note key objects.
 * @param {any} sort - Additional parameter used in commitment calculation.
 * @param {Object} merkleTree - Merkle tree instance with generateProof, depth, and root properties.
 * @param {boolean} isJoinSplit - True for JoinSplit circuit, false for Ownership.
 * @returns {Object} Proof object with circuit-specific fields (nullifiers, commitments, etc.).
 */
async function generateProof(
  message,
  valuesIn,
  keysIn,
  valuesOut,
  keysOut,
  sort,
  merkleTree,
  isJoinSplit,
) {
  const commitmentsOut = []; // Commitments for output notes
  const nullifiers = []; // Nullifiers for input notes
  const pathIndices = []; // Merkle path indices for each input note
  let pathElements = []; // Flattened Merkle path elements

  // Process each input note
  for (let i = 0; i < valuesIn.length; i++) {
    // Compute commitment for current input note (using value and public key)
    const cmt = utils.getCommitment(valuesIn[i], keysIn[i].publicKey, sort);

    // Special handling for zero-value notes (dummy notes)
    if (valuesIn[i] === 0n) {
      pathIndices[i] = 0; // Set index to 0
      pathElements.push(new Array(merkleTree.depth).fill(0n)); // Fill with zero path
    } else {
      // Generate Merkle proof to verify note existence in the tree
      const merkleProof = merkleTree.generateProof(cmt);
      pathIndices[i] = merkleProof.indices; // Save path indices
      pathElements.push(merkleProof.elements); // Save path elements
    }
    // Compute nullifier (using private key and path index to prevent double-spending)
    nullifiers[i] = utils.getNullifier(keysIn[i].privateKey, pathIndices[i]);
  }

  // Process each output note (generate commitments)
  for (let i = 0; i < valuesOut.length; i++) {
    commitmentsOut[i] = utils.getCommitment(valuesOut[i], keysOut[i].publicKey, sort);
  }

  // Flatten path elements array to match circuit input structure
  pathElements = pathElements.flat(1);

  // Select circuit-specific artifacts
  const { ws, pk } = chooseArtifacts(isJoinSplit);

  // Construct full circuit input object
  const circuitInputs = {
    message,
    valuesIn,
    privateKeys: keysIn.map((k) => k.privateKey),
    merkleRoot: merkleTree.root,
    pathElements,
    pathIndices,
    nullifiers,
    recipientPK: keysOut.map((k) => k.publicKey),
    valuesOut,
    sort,
    commitmentsOut,
  };

  // Generate full proof using snarkjs
  const fullProof = await snarkjs.groth16.fullProve(circuitInputs, ws, pk);

  // Format proof for Solidity compatibility
  const solidityProof = formatProof(fullProof.proof);

  // Return result structured according to circuit type
  return isJoinSplit
    ? { // JoinSplit: multiple inputs and outputs
      proof: solidityProof,
      treeNumber: 0, // Placeholder tree identifier
      message,
      merkleRoot: merkleTree.root,
      nullifiers,
      commitments: commitmentsOut,
    }
    : { // Ownership: single input and output
      proof: solidityProof,
      treeNumber: 0,
      message,
      merkleRoot: merkleTree.root,
      nullifier: nullifiers[0],
      commitment: commitmentsOut[0],
    };
}

// Export module methods
module.exports = {
  generateProof,
};
