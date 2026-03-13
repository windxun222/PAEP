const crypto = require('crypto');
const { poseidon } = require('circomlibjs');
const ethers = require('ethers');

/// @dev The scalar field size of the BN254 curve used in SNARKs.
const SNARK_SCALAR_FIELD = BigInt(
  '21888242871839275222246405745257275088548364400416034343698204186575808495617',
);

/**
 * Converts a Buffer to a BigInt.
 * @param {Buffer} buf - The input buffer.
 * @returns {bigint} The buffer content as a BigInt.
 */
function buffer2BigInt(buf) {
  if (buf.length === 0) {
    return 0n;
  }
  return BigInt(`0x${buf.toString('hex')}`);
}

/**
 * Generates a random key pair (private and public key) using Poseidon hash.
 * @returns {Object} An object containing privateKey and publicKey as BigInts.
 */
function getKeyPair() {
  const privateKey = poseidon([buffer2BigInt(Buffer.from(crypto.randomBytes(32)))]);
  const publicKey = poseidon([privateKey]);
  return {
    privateKey,
    publicKey,
  };
}

/**
 * Computes a nullifier from a private key and path indices.
 * @param {bigint} privateKey - The private key of the note.
 * @param {bigint} pathIndices - The Merkle path indices.
 * @returns {bigint} The nullifier hash.
 */
function getNullifier(privateKey, pathIndices) {
  return poseidon([privateKey, pathIndices]);
}

/**
 * Computes a commitment from a value, public key, and sort parameter.
 * @param {bigint} value - The note value.
 * @param {bigint} publicKey - The recipient's public key.
 * @param {any} sort - Additional sorting parameter.
 * @returns {bigint} The commitment hash.
 */
function getCommitment(value, publicKey, sort) {
  return poseidon([value, publicKey, sort]);
}

/**
 * Computes the Keccak256 hash of the input and reduces it modulo SNARK_SCALAR_FIELD.
 * @param {Buffer|Uint8Array|string} preimage - The data to hash.
 * @returns {bigint} The hash modulo the scalar field.
 */
function keccak256(preimage) {
  return (
    buffer2BigInt(Buffer.from(ethers.utils.keccak256(preimage).slice(2), 'hex'))
    % SNARK_SCALAR_FIELD
  );
}

/**
 * Recursively converts all BigInt values in an object or array to decimal strings.
 * Useful for JSON serialization.
 * @param {any} o - The input value (can be BigInt, array, object, or primitive).
 * @returns {any} The same structure with BigInts replaced by strings.
 */
function stringifyBigInts(o) {
  if ((typeof (o) === 'bigint') || o.eq !== undefined) {
    return o.toString(10);
  } if (Array.isArray(o)) {
    return o.map(stringifyBigInts);
  } if (typeof o === 'object') {
    const res = {};
    const keys = Object.keys(o);
    keys.forEach((k) => {
      res[k] = stringifyBigInts(o[k]);
    });
    return res;
  }
  return o;
}

module.exports = {
  SNARK_SCALAR_FIELD,
  stringifyBigInts,
  poseidon,
  getKeyPair,
  getCommitment,
  getNullifier,
  keccak256,
};
