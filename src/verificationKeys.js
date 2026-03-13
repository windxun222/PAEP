/* eslint-disable no-plusplus */ // Disable ESLint check for ++ operator (allow i++)
const fs = require('fs'); // File system module for reading key files

/**
 * Formats raw verification key data into a structured object.
 * Converts string numbers from JSON to BigInt and restructures into the format required by snarkjs.
 * @param {Object} vkey - Raw verification key object.
 * @returns {Object} Formatted verification key object containing:
 *   - alpha1: G1 point coordinates
 *   - beta2/gamma2/delta2: G2 point coordinates
 *   - ic: Array of circuit input points (G1 points)
 */
function formatVKey(vkey) {
  const ic = []; // Initialize ic array (for input points)

  // Iterate over the raw IC array (input constraint points)
  for (let i = 0; i < vkey.IC.length; i++) {
    ic.push({
      x: BigInt(vkey.IC[i][0]), // Convert X coordinate to BigInt
      y: BigInt(vkey.IC[i][1]), // Convert Y coordinate to BigInt
    });
  }

  // Return the restructured verification key
  return {
    // G1 point (alpha1)
    alpha1: {
      x: BigInt(vkey.vk_alpha_1[0]),
      y: BigInt(vkey.vk_alpha_1[1]),
    },
    // eslint-disable-next-line max-len
    // G2 point (beta2) ¨C coordinate order swapped: original format [ [x1,x2], [y1,y2] ] -> [ x2, x1 ]
    beta2: {
      x: [BigInt(vkey.vk_beta_2[0][1]), BigInt(vkey.vk_beta_2[0][0])],
      y: [BigInt(vkey.vk_beta_2[1][1]), BigInt(vkey.vk_beta_2[1][0])],
    },
    // G2 point (gamma2) ¨C coordinate order swapped
    gamma2: {
      x: [BigInt(vkey.vk_gamma_2[0][1]), BigInt(vkey.vk_gamma_2[0][0])],
      y: [BigInt(vkey.vk_gamma_2[1][1]), BigInt(vkey.vk_gamma_2[1][0])],
    },
    // G2 point (delta2) ¨C coordinate order swapped
    delta2: {
      x: [BigInt(vkey.vk_delta_2[0][1]), BigInt(vkey.vk_delta_2[0][0])],
      y: [BigInt(vkey.vk_delta_2[1][1]), BigInt(vkey.vk_delta_2[1][0])],
    },
    ic, // Processed input point array
  };
}

/**
 * Retrieves pre-processed verification keys.
 * Synchronously reads verification key files for both circuits and formats them.
 * @returns {Array} Array containing two formatted verification keys:
 *   [0]: JoinSplit circuit key
 *   [1]: Ownership circuit key
 */
function getVerificationKeys() {
  // Read and format the JoinSplit circuit verification key
  const vkJS = formatVKey(
    JSON.parse(fs.readFileSync('./build/JoinSplit.json')), // Synchronously read file and parse JSON
  );

  // Read and format the Ownership circuit verification key
  const vkOwn = formatVKey(
    JSON.parse(fs.readFileSync('./build/Ownership.json')),
  );

  return [vkJS, vkOwn]; // Return an array of both keys
}

// Export module functions
module.exports = {
  getVerificationKeys,
};
