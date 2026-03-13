/* global describe it before beforeEach afterEach */
// Import required modules
const fs = require('fs'); // File system module
const snarkjs = require('snarkjs'); // Zero-knowledge proof library
const crypto = require('crypto'); // Crypto module for random bytes
const { stringifyBigInts } = require('../src/utils'); // Utility: convert BigInt to string

// Destructure zKey and r1cs from snarkjs
const { zKey, r1cs } = snarkjs;

// Test suite: Setup Phase (trusted setup for zero-knowledge proofs)
describe('Setup Phase', async () => {
  const TREE_DEPTH = 16; // Merkle tree depth
  const ptauPath = './build/powersOfTau28_hez_final_20.ptau'; // Pre-generated powersOfTau file path
  let startTime = 0; // Record test start time
  let label = ''; // Current test label
  const seperator = '#########################################\n'; // Report separator

  // Sub-suite: Trusted setup for JoinSplit circuit
  describe('JoinSplit', async () => {
    const path = './report/JoinSplit'; // Report file path for JoinSplit
    const jsTmp = './build/JoinsSplit.tmp'; // Temporary file path

    // Before all tests: initialize report file
    before(async () => {
      fs.appendFileSync(path, seperator); // Add separator line
      fs.appendFileSync(path, `Merkle Tree Depth = ${TREE_DEPTH}\n`); // Record Merkle tree depth
    });

    // Before each test: record start time
    beforeEach(async () => {
      startTime = performance.now(); // Get current high-precision time
    });

    // After each test: calculate and record elapsed time
    afterEach(async () => {
      // eslint-disable-next-line max-len
      const time = Math.round(performance.now() - startTime); // Calculate elapsed time in milliseconds
      fs.appendFileSync(path, `${label}: ${time}\n`); // Write elapsed time to report
    });

    // Test case: Prepare phase-2 trusted setup for JoinSplit circuit
    it('Should prepare phase-2 of the JoinSplit trusted setup', async () => {
      label = 'Setup'; // Set current operation label
      const jsR1CS = './build/JoinSplit.r1cs'; // R1CS constraint file path

      // Get R1CS file info (constraints, witness, statement)
      const data = await r1cs.info(jsR1CS);
      // Write circuit info to report
      fs.appendFileSync(path, `Constraints: ${data.nConstraints}\nWitness: ${data.nPrvInputs}\nStatement: ${data.nPubInputs}\n`);

      // Generate initial zKey file (using powersOfTau)
      await zKey.newZKey(jsR1CS, ptauPath, jsTmp);
    });

    // Test case: Contribute randomness to JoinSplit setup
    it('Should contribute to JoinSplit setup', async () => {
      label = 'Contribute'; // Set current operation label
      const jsPK = './build/JoinSplit.zkey'; // Final zKey file path
      const jsVK = './build/JoinSplit.json'; // Verification key file path

      // Generate 32-byte random hex string as contribution
      const random = crypto.randomBytes(32).toString('hex');
      // Perform contribution (add randomness)
      await zKey.contribute(jsTmp, jsPK, 'Alice', random);
      // eslint-disable-next-line no-trailing-spaces
      
      // Export verification key
      const vKey = await zKey.exportVerificationKey(jsPK);
      // Format and save verification key
      const vk = JSON.stringify(stringifyBigInts(vKey), null, 1);
      fs.writeFileSync(jsVK, vk);

      // Clean up temporary file
      fs.rmSync(jsTmp);
    });
  });

  // Sub-suite: Trusted setup for Ownership circuit (similar structure to JoinSplit)
  describe('Ownership', async () => {
    const path = './report/Ownership'; // Report file path for Ownership
    const ownTmp = './build/OwnerShip.tmp'; // Temporary file path

    before(async () => {
      fs.appendFileSync(path, seperator);
      fs.appendFileSync(path, `Merkle Tree Depth = ${TREE_DEPTH}\n`);
    });

    beforeEach(async () => {
      startTime = performance.now();
    });

    afterEach(async () => {
      const time = Math.round(performance.now() - startTime);
      fs.appendFileSync(path, `${label}: ${time}ms\n`); // Note: unit explicitly marked as ms
    });

    // Test case: Prepare phase-2 trusted setup for Ownership circuit
    it('Should prepare phase-2 of the Ownership trusted setup', async () => {
      label = 'Setup';
      const ownR1CS = './build/OwnerShip.r1cs';
      const data = await r1cs.info(ownR1CS);
      fs.appendFileSync(path, `Constraints: ${data.nConstraints}\nWitness: ${data.nPrvInputs}\nStatement: ${data.nPubInputs}\n`);
      await zKey.newZKey(ownR1CS, ptauPath, ownTmp);
    });

    // Test case: Contribute randomness to Ownership setup
    it('Should contribute to Ownership setup', async () => {
      label = 'Contribute';
      const ownPK = './build/OwnerShip.zkey';
      const ownVK = './build/OwnerShip.json';
      const random = crypto.randomBytes(32).toString('hex');
      await zKey.contribute(ownTmp, ownPK, 'Alice', random);
      const vKey = await zKey.exportVerificationKey(ownPK);
      const vk = JSON.stringify(stringifyBigInts(vKey), null, 1);
      fs.writeFileSync(ownVK, vk);
      fs.rmSync(ownTmp);
    });
  });
});
