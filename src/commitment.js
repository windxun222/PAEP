// eslint-disable-next-line import/no-extraneous-dependencies
const { keccak256 } = require('js-sha3');

const SNARK_SCALAR_FIELD = BigInt(
  '21888242871839275222246405745257275088548364400416034343698204186575808495617',
);

/**
 * Converts a bigint or number to a 32-byte big-endian Uint8Array (left-padded with zeros).
 * Matches Solidity's uint256 memory representation.
 * @param {bigint|number} value - The value to convert.
 * @returns {Uint8Array} 32-byte array, big-endian, left-padded.
 */
function to32Bytes(value) {
  let hex = value.toString(16);
  if (hex.length % 2 !== 0) hex = `0${hex}`;
  const bytes = Uint8Array.from(Buffer.from(hex, 'hex'));
  const result = new Uint8Array(32);
  // eslint-disable-next-line max-len
  result.set(bytes, 32 - bytes.length); // right-align = left-pad, consistent with uint256 big-endian
  return result;
}

/**
 * Converts an Ethereum address (0x-prefixed) to a 20-byte Uint8Array.
 * @param {string} address - The Ethereum address.
 * @returns {Uint8Array} 20-byte array.
 * @throws {Error} If the address is invalid.
 */
function addressTo20Bytes(address) {
  if (!address || !address.startsWith('0x') || address.length !== 42) {
    throw new Error(`Invalid Ethereum address: ${address}`);
  }
  const hex = address.slice(2);
  const bytes = Uint8Array.from(Buffer.from(hex, 'hex'));
  if (bytes.length !== 20) throw new Error('Address must be 20 bytes');
  return bytes;
}

/**
 * Concatenates multiple Uint8Arrays.
 * @param {...Uint8Array} arrays - Arrays to concatenate.
 * @returns {Uint8Array} The concatenated result.
 */
function concatBytes(...arrays) {
  const totalLength = arrays.reduce((sum, arr) => sum + arr.length, 0);
  const result = new Uint8Array(totalLength);
  let offset = 0;
  // eslint-disable-next-line no-restricted-syntax
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
}

/**
 * Computes the Keccak256 hash of the given data and returns it as a BigInt.
 * Uses js-sha3's keccak256, which matches Solidity's keccak256.
 * @param {Uint8Array} data - The data to hash.
 * @returns {bigint} The hash as a BigInt.
 */
function keccak256ToBigInt(data) {
  const hasher = keccak256.create();
  hasher.update(data);
  const hashBuffer = Buffer.from(hasher.digest());
  return BigInt(`0x${hashBuffer.toString('hex')}`);
}

/**
 * Calculates the ERC1155 commitment token UID exactly as in the Solidity contract.
 * Solidity reference:
 *   tokenUID = keccak256(abi.encodePacked(address, id)) % SNARK_SCALAR_FIELD
 *
 * @param {string} tokenContractAddress - ERC1155 contract address (e.g., "0x123...").
 * @param {bigint|number} tokenId - Token ID.
 * @returns {bigint} tokenUID (commitment).
 */
function calculateERC1155Commitment(tokenContractAddress, tokenId) {
  // Step 1: keccak256(abi.encodePacked(address, id)) % SNARK_SCALAR_FIELD
  const addrBytes = addressTo20Bytes(tokenContractAddress);
  const idBytes = to32Bytes(BigInt(tokenId));
  const packed1 = concatBytes(addrBytes, idBytes);
  const hash1 = keccak256ToBigInt(packed1);
  const tokenUID = hash1 % SNARK_SCALAR_FIELD;

  return tokenUID;
}

/**
 * Calculates the RCmt value exactly as in the Solidity snippet:
 *   uint256 RCmt = uint256(keccak256(abi.encodePacked(_params.publicKeys))) % SNARK_SCALAR_FIELD;
 *
 * Solidity's abi.encodePacked(uint256[]) encodes each uint256 as 32-byte big-endian,
 * concatenated directly (no length prefix).
 *
 * @param {Array<bigint|number>} publicKeys - Array of uint256 values (non-negative).
 * @returns {bigint} RCmt = keccak256(packed) % SNARK_SCALAR_FIELD.
 * @throws {Error} If input is not an array or contains negative values.
 */
function calculateRCmt(publicKeys) {
  if (!Array.isArray(publicKeys)) {
    throw new Error('publicKeys must be an array');
  }

  // Convert each element to 32-byte big-endian Uint8Array
  const byteArrays = publicKeys.map((key) => {
    const val = BigInt(key);
    if (val < 0n) {
      throw new Error('uint256 values must be non-negative');
    }
    return to32Bytes(val);
  });

  // Concatenate all 32-byte chunks (abi.encodePacked behavior)
  const packed = concatBytes(...byteArrays);

  // Compute Keccak256 hash and convert to bigint
  const hash = keccak256ToBigInt(packed);

  // Modulo SNARK_SCALAR_FIELD
  return hash % SNARK_SCALAR_FIELD;
}

module.exports = { calculateERC1155Commitment, calculateRCmt };
