/* eslint-disable no-undef */
/* eslint-disable no-shadow */
const { expect } = require('chai');
const poseidonGenContract = require('circomlibjs/src/poseidon_gencontract');
const prover = require('../src/prover');
const utils = require('../src/utils');
const MerkleTree = require('../src/merkle');
const { getVerificationKeys } = require('../src/verificationKeys');
const commitment = require('../src/commitment');

// Contract instances
let wsgm;
let nft721;
let nft1155;

// Signers
let alice; let bob; let charlie; let david; let eve;
let wsgmAlice; let wsgmBob; let wsgmCharlie; let wsgmDavid; let wsgmEve;

// Merkle tree instance
let merkleTree;
let snapshotId;
const TREE_DEPTH = 16;

/**
 * Extracts the Commitment event value from a transaction receipt.
 * @param {ethers.ContractTransaction} tx - The transaction to wait for.
 * @returns {Promise<bigint>} The commitment value from the event.
 */
async function getCommitmentFromTx(tx) {
  const rc = await tx.wait();
  const event = rc.events.find((ev) => ev.event === 'Commitment');
  const [commitment] = event.args;
  return commitment.toBigInt();
}

describe('WSGM', () => {
  beforeEach(async () => {
    // Initialize a fresh Merkle tree and take a snapshot before each test
    merkleTree = new MerkleTree(TREE_DEPTH);
    snapshotId = await ethers.provider.send('evm_snapshot');
  });

  afterEach(async () => {
    // Revert to the snapshot after each test
    await ethers.provider.send('evm_revert', [snapshotId]);
  });

  before(async () => {
    // Load verification keys and set up signers
    const vkeys = getVerificationKeys();
    [deployer, alice, bob, charlie, david, eve] = await ethers.getSigners();

    // Deploy ERC721 and ERC1155 mock contracts
    const NFT721 = await ethers.getContractFactory('NFT721');
    nft721 = await NFT721.deploy('NFT721', '721');
    await nft721.deployed();

    const NFT1155 = await ethers.getContractFactory('NFT1155');
    nft1155 = await NFT1155.deploy('https://example.com/tokens/{id}.json');
    await nft1155.deployed();
    await nft1155.mint(alice.address, 1, 100);

    // Overwrite Poseidon artifacts and deploy libraries
    await overwriteArtifact('PoseidonT3', poseidonGenContract.createCode(2));
    const PoseidonT3 = await ethers.getContractFactory('PoseidonT3');
    const poseidonT3 = await PoseidonT3.deploy();

    await overwriteArtifact('PoseidonT4', poseidonGenContract.createCode(3));
    const PoseidonT4 = await ethers.getContractFactory('PoseidonT4');
    const poseidonT4 = await PoseidonT4.deploy();

    // Deploy WSGM with linked Poseidon libraries
    const WSGM = await ethers.getContractFactory('WSGM', {
      libraries: {
        PoseidonT3: poseidonT3.address,
        PoseidonT4: poseidonT4.address,
      },
    });
    wsgm = await WSGM.deploy();
    await wsgm.initializeWSGM(TREE_DEPTH, vkeys);

    // Create signer-specific contract instances
    wsgmAlice = wsgm.connect(alice);
    wsgmBob = wsgm.connect(bob);
    wsgmCharlie = wsgm.connect(charlie);
    wsgmDavid = wsgm.connect(david);
    wsgmEve = wsgm.connect(eve);
  });

  it('0 Alice should swap her NFT for payment from Bob', async () => {
    // Setup NFT deposit by Alice
    const NFT_ID = 10n;
    const nftKeyDeposit = utils.getKeyPair();

    await nft721.mintUniqueTokenTo(alice.address, NFT_ID);
    await nft721.connect(alice).approve(wsgm.address, NFT_ID);

    let tx = await wsgmAlice.depositNFT(NFT_ID, nft721.address, nftKeyDeposit.publicKey);
    let cmt = await getCommitmentFromTx(tx);
    merkleTree.insertLeaves([cmt]);

    // Bob deposits two notes of 10 ETH each
    const depositAmount = ethers.utils.parseEther('10').toBigInt();
    const fundKeys = [utils.getKeyPair(), utils.getKeyPair()];

    tx = await wsgmBob.depositFunds(fundKeys[0].publicKey, { value: depositAmount });
    cmt = await getCommitmentFromTx(tx);
    merkleTree.insertLeaves([cmt]);

    tx = await wsgmBob.depositFunds(fundKeys[1].publicKey, { value: depositAmount });
    cmt = await getCommitmentFromTx(tx);
    merkleTree.insertLeaves([cmt]);

    // Compute UID for the NFT (consistent with contract)
    const uid = BigInt(
      ethers.utils.solidityKeccak256(['uint256', 'uint160'], [NFT_ID, BigInt(nft721.address)]),
    ) % utils.SNARK_SCALAR_FIELD;

    // Generate keys for swap participants
    const bobNFTKey = utils.getKeyPair();
    const bobChangeKey = utils.getKeyPair();
    const alicePaymentKey = utils.getKeyPair();

    // Prepare commitments for swap
    const nftCommitment = utils.getCommitment(uid, bobNFTKey.publicKey, 0);
    const paymentAmount = ethers.utils.parseEther('15').toBigInt();
    const changeAmount = depositAmount * 2n - paymentAmount;
    const paymentCommitment = utils.getCommitment(paymentAmount, alicePaymentKey.publicKey, 0);

    // Generate Ownership proof (NFT transfer from Alice to Bob)
    const ownParams = await prover.generateProof(
      paymentCommitment,
      [uid],
      [nftKeyDeposit],
      [uid],
      [bobNFTKey],
      0,
      merkleTree,
      false, // isJoinSplit = false
    );

    // Generate JoinSplit proof (ETH transfer from Bob to Alice with change)
    const jsParams = await prover.generateProof(
      nftCommitment,
      [depositAmount, depositAmount],
      fundKeys,
      [paymentAmount, changeAmount],
      [alicePaymentKey, bobChangeKey],
      0,
      merkleTree,
      true, // isJoinSplit = true
    );

    // Execute swap on-chain
    tx = await wsgm.swap(jsParams, ownParams);
    const commitments = [...jsParams.commitments, ownParams.commitment];
    merkleTree.insertLeaves(commitments);

    // Alice withdraws the payment to her public address
    const dummyKey = utils.getKeyPair();
    const aliceJS = await prover.generateProof(
      0n,
      [paymentAmount, 0n],
      [alicePaymentKey, dummyKey],
      [paymentAmount, 0n],
      [{ publicKey: BigInt(alice.address) }, dummyKey],
      0,
      merkleTree,
      true,
    );

    await wsgmAlice.withdrawFunds(paymentAmount, alice.address, aliceJS);

    // Bob withdraws the NFT to his public address
    const bobNFT = await prover.generateProof(
      0n,
      [uid],
      [bobNFTKey],
      [uid],
      [{ publicKey: BigInt(bob.address) }],
      0,
      merkleTree,
      false,
    );

    await wsgmBob.withdrawNFT(NFT_ID, nft721.address, bob.address, bobNFT);
    const owner = await nft721.ownerOf(NFT_ID);
    expect(owner).to.equal(bob.address);
  });

  it('1 Alice should deposit ERC1155 and perform a partial withdraw', async () => {
    const TOKEN_ID = 1;
    const INITIAL_DEPOSIT_AMOUNT = 10n;
    const WITHDRAW_AMOUNT = 6n;
    const REMAINING_AMOUNT = INITIAL_DEPOSIT_AMOUNT - WITHDRAW_AMOUNT;

    // Approve and deposit ERC1155 tokens
    await nft1155.connect(alice).setApprovalForAll(wsgm.address, true);
    const aliceInitialKey = utils.getKeyPair();

    const depositTx = await wsgmAlice.depositERC1155(
      nft1155.address,
      TOKEN_ID,
      INITIAL_DEPOSIT_AMOUNT,
      aliceInitialKey.publicKey,
    );

    const depositCommitment = await getCommitmentFromTx(depositTx);
    merkleTree.insertLeaves([depositCommitment]);

    // Prepare recipient and change keys
    const recipientKeyForWithdraw = { publicKey: BigInt(alice.address) };
    const changeKey = utils.getKeyPair();
    const dummyKey = utils.getKeyPair();
    const sortCommitment = commitment.calculateERC1155Commitment(
      nft1155.address,
      TOKEN_ID,
    );

    // Generate JoinSplit proof to split deposit into withdraw amount and change
    const joinSplitParams = await prover.generateProof(
      0n,
      [INITIAL_DEPOSIT_AMOUNT, 0n],
      [aliceInitialKey, dummyKey],
      [WITHDRAW_AMOUNT, REMAINING_AMOUNT],
      [recipientKeyForWithdraw, changeKey],
      sortCommitment,
      merkleTree,
      true,
    );

    // Execute withdraw (ERC1155 to Alice's public address)
    await wsgmAlice.withdrawERC1155(
      nft1155.address,
      TOKEN_ID,
      WITHDRAW_AMOUNT,
      alice.address,
      joinSplitParams,
    );
  });

  it('2 Alice deposits 100 ERC-1155 privately -- splits 60 to contract + 40 change -- batch pays 20 each to CDE -- ACDE withdraw', async () => {
    const TOKEN_ID = 1;
    await nft1155.connect(alice).setApprovalForAll(wsgm.address, true);
    const aliceDepositKey = utils.getKeyPair();

    // Alice deposits 100 tokens
    const depositTx = await wsgmAlice.depositERC1155(
      nft1155.address,
      TOKEN_ID,
      100n,
      aliceDepositKey.publicKey,
    );
    const depositCommitment = await getCommitmentFromTx(depositTx);
    merkleTree.insertLeaves([depositCommitment]);

    // Prepare keys for batch payment and change
    const contractPublicKey = utils.getKeyPair();
    const changeKey = utils.getKeyPair();
    const dummyKey = utils.getKeyPair();
    const sortCommitment = commitment.calculateERC1155Commitment(nft1155.address, TOKEN_ID);

    // Recipient keys for Charlie, David, Eve
    const CC = utils.getKeyPair();
    const DD = utils.getKeyPair();
    const EE = utils.getKeyPair();

    // Batch payment amounts and public keys (first element is total, subsequent are per recipient)
    const amounts = [60n, 20n, 20n, 20n];
    const publicKeys = [
      contractPublicKey.publicKey,
      CC.publicKey,
      DD.publicKey,
      EE.publicKey,
    ];
    const RCmt1 = commitment.calculateRCmt(publicKeys);
    const RCmt2 = commitment.calculateRCmt(amounts);
    const RCmt = commitment.calculateRCmt([RCmt1, RCmt2]);

    // Generate JoinSplit proof to split deposit into batch total and change
    const joinSplitParams = await prover.generateProof(
      0n,
      [100n, 0n],
      [aliceDepositKey, dummyKey],
      [60n, 40n],
      [
        { publicKey: BigInt(RCmt) },
        changeKey,
      ],
      sortCommitment,
      merkleTree,
      true,
    );

    // Prepare batch payment parameters
    const batchPayParams = {
      tokenContract: nft1155.address,
      id: TOKEN_ID,
      amounts,
      publicKeys,
      tx: joinSplitParams,
    };

    // Execute batch payment
    const batchTx = await wsgmAlice.batchPayERC1155(batchPayParams);
    const rc = await batchTx.wait();
    const newCommitments = rc.events
      .filter((ev) => ev.event === 'Commitment')
      .map((ev) => BigInt(ev.args[0]));
    merkleTree.insertLeaves(newCommitments);

    // Alice withdraws her change (40 tokens)
    const dummyKey2 = utils.getKeyPair();
    const aliceWithdrawProof = await prover.generateProof(
      0n,
      [40n, 0n],
      [changeKey, dummyKey2],
      [40n, 0n],
      [
        { publicKey: BigInt(alice.address) },
        dummyKey2,
      ],
      sortCommitment,
      merkleTree,
      true,
    );

    await wsgmAlice.withdrawERC1155(
      nft1155.address,
      TOKEN_ID,
      40n,
      alice.address,
      aliceWithdrawProof,
    );

    // Charlie withdraws his 20 tokens
    const dummyKey3 = utils.getKeyPair();
    const charlieWithdrawProof = await prover.generateProof(
      0n,
      [20n, 0n],
      [CC, dummyKey3],
      [20n, 0n],
      [
        { publicKey: BigInt(charlie.address) },
        dummyKey3,
      ],
      sortCommitment,
      merkleTree,
      true,
    );

    await wsgmCharlie.withdrawERC1155(
      nft1155.address,
      TOKEN_ID,
      20n,
      charlie.address,
      charlieWithdrawProof,
    );

    // David withdraws his 20 tokens
    const dummyKey4 = utils.getKeyPair();
    const davidWithdrawProof = await prover.generateProof(
      0n,
      [20n, 0n],
      [DD, dummyKey4],
      [20n, 0n],
      [
        { publicKey: BigInt(david.address) },
        dummyKey4,
      ],
      sortCommitment,
      merkleTree,
      true,
    );

    await wsgmDavid.withdrawERC1155(
      nft1155.address,
      TOKEN_ID,
      20n,
      david.address,
      davidWithdrawProof,
    );

    // Eve withdraws her 20 tokens
    const dummyKey5 = utils.getKeyPair();
    const eveWithdrawProof = await prover.generateProof(
      0n,
      [20n, 0n],
      [EE, dummyKey5],
      [20n, 0n],
      [
        { publicKey: BigInt(eve.address) },
        dummyKey5,
      ],
      sortCommitment,
      merkleTree,
      true,
    );

    await wsgmEve.withdrawERC1155(
      nft1155.address,
      TOKEN_ID,
      20n,
      eve.address,
      eveWithdrawProof,
    );

    // Verify final balances
    const a1 = await nft1155.balanceOf(alice.address, TOKEN_ID);
    const b2 = await nft1155.balanceOf(bob.address, TOKEN_ID);
    const c3 = await nft1155.balanceOf(charlie.address, TOKEN_ID);
    const d4 = await nft1155.balanceOf(david.address, TOKEN_ID);
    const e5 = await nft1155.balanceOf(eve.address, TOKEN_ID);

    expect(a1).to.equal(40n);
    expect(b2).to.equal(0n);
    expect(c3).to.equal(20n);
    expect(d4).to.equal(20n);
    expect(e5).to.equal(20n);
  });

  it('3 Alice deposits 100 ETH privately -- splits 60 to contract + 40 change -- batch pays 20 ETH each to CDE -- ACDE withdraw', async () => {
    const depositAmount = ethers.utils.parseEther('100');
    const aliceDepositKey = utils.getKeyPair();

    // Alice deposits 100 ETH
    const depositTx = await wsgmAlice.depositFunds(aliceDepositKey.publicKey, {
      value: depositAmount,
    });
    const depositCommitment = await getCommitmentFromTx(depositTx);
    merkleTree.insertLeaves([depositCommitment]);

    // Prepare keys
    const contractPublicKey = utils.getKeyPair();
    const changeKey = utils.getKeyPair();
    const dummyKey = utils.getKeyPair();
    const ETH_TOKEN_UID = 0n;

    // Recipient keys for Charlie, David, Eve
    const CC = utils.getKeyPair();
    const DD = utils.getKeyPair();
    const EE = utils.getKeyPair();

    // Batch payment amounts and public keys
    const amounts = [
      ethers.utils.parseEther('60').toBigInt(),
      ethers.utils.parseEther('20').toBigInt(),
      ethers.utils.parseEther('20').toBigInt(),
      ethers.utils.parseEther('20').toBigInt(),
    ];
    const publicKeys = [
      contractPublicKey.publicKey,
      CC.publicKey,
      DD.publicKey,
      EE.publicKey,
    ];

    const RCmt1 = commitment.calculateRCmt(publicKeys);
    const RCmt2 = commitment.calculateRCmt(amounts);
    const RCmt = commitment.calculateRCmt([RCmt1, RCmt2]);

    // Generate JoinSplit proof to split deposit into batch total (60) and change (40)
    const joinSplitParams = await prover.generateProof(
      0n,
      [depositAmount.toBigInt(), 0n],
      [aliceDepositKey, dummyKey],
      [
        ethers.utils.parseEther('60').toBigInt(),
        ethers.utils.parseEther('40').toBigInt(),
      ],
      [
        { publicKey: BigInt(RCmt) },
        changeKey,
      ],
      ETH_TOKEN_UID,
      merkleTree,
      true,
    );

    // Execute batch payment
    const batchPayParams = {
      amounts,
      publicKeys,
      tx: joinSplitParams,
    };

    const batchTx = await wsgmAlice.batchPayETH(batchPayParams);
    const rc = await batchTx.wait();
    const newCommitments = rc.events
      .filter((ev) => ev.event === 'Commitment')
      .map((ev) => BigInt(ev.args[0]));
    merkleTree.insertLeaves(newCommitments);

    // Charlie withdraws 20 ETH
    const charlieDummyKey = utils.getKeyPair();
    const charlieWithdrawProof = await prover.generateProof(
      0n,
      [ethers.utils.parseEther('20').toBigInt(), 0n],
      [CC, charlieDummyKey],
      [ethers.utils.parseEther('20').toBigInt(), 0n],
      [
        { publicKey: BigInt(charlie.address) },
        charlieDummyKey,
      ],
      ETH_TOKEN_UID,
      merkleTree,
      true,
    );
    await wsgmCharlie.withdrawFunds(
      ethers.utils.parseEther('20'),
      charlie.address,
      charlieWithdrawProof,
    );

    // David withdraws 20 ETH
    const davidDummyKey = utils.getKeyPair();
    const davidWithdrawProof = await prover.generateProof(
      0n,
      [ethers.utils.parseEther('20').toBigInt(), 0n],
      [DD, davidDummyKey],
      [ethers.utils.parseEther('20').toBigInt(), 0n],
      [
        { publicKey: BigInt(david.address) },
        davidDummyKey,
      ],
      ETH_TOKEN_UID,
      merkleTree,
      true,
    );

    await wsgmDavid.withdrawFunds(
      ethers.utils.parseEther('20'),
      david.address,
      davidWithdrawProof,
    );

    // Eve withdraws 20 ETH
    const eveDummyKey = utils.getKeyPair();
    const eveWithdrawProof = await prover.generateProof(
      0n,
      [ethers.utils.parseEther('20').toBigInt(), 0n],
      [EE, eveDummyKey],
      [ethers.utils.parseEther('20').toBigInt(), 0n],
      [
        { publicKey: BigInt(eve.address) },
        eveDummyKey,
      ],
      ETH_TOKEN_UID,
      merkleTree,
      true,
    );

    await wsgmEve.withdrawFunds(
      ethers.utils.parseEther('20'),
      eve.address,
      eveWithdrawProof,
    );

    // Alice withdraws her change (40 ETH)
    const aliceDummyKey = utils.getKeyPair();
    const aliceWithdrawProof = await prover.generateProof(
      0n,
      [ethers.utils.parseEther('40').toBigInt(), 0n],
      [changeKey, aliceDummyKey],
      [ethers.utils.parseEther('40').toBigInt(), 0n],
      [
        { publicKey: BigInt(alice.address) },
        aliceDummyKey,
      ],
      ETH_TOKEN_UID,
      merkleTree,
      true,
    );

    await wsgmAlice.withdrawFunds(
      ethers.utils.parseEther('40'),
      alice.address,
      aliceWithdrawProof,
    );
  });

  it('4 Alice should swap her ERC1155 tokens for payment from Bob', async () => {
    const TOKEN_ID = 1n;
    const TOKEN_AMOUNT = 50n;
    const tokenKeyDeposit = utils.getKeyPair();

    // Alice deposits ERC1155 tokens
    await nft1155.connect(alice).setApprovalForAll(wsgm.address, true);

    let tx = await wsgmAlice.depositERC1155(
      nft1155.address,
      TOKEN_ID,
      TOKEN_AMOUNT,
      tokenKeyDeposit.publicKey,
    );
    let cmt = await getCommitmentFromTx(tx);
    merkleTree.insertLeaves([cmt]);

    // Bob deposits two ETH notes of 10 each
    const depositAmount = ethers.utils.parseEther('10').toBigInt();
    const fundKeys = [utils.getKeyPair(), utils.getKeyPair()];

    tx = await wsgmBob.depositFunds(fundKeys[0].publicKey, { value: depositAmount });
    cmt = await getCommitmentFromTx(tx);
    merkleTree.insertLeaves([cmt]);

    tx = await wsgmBob.depositFunds(fundKeys[1].publicKey, { value: depositAmount });
    cmt = await getCommitmentFromTx(tx);
    merkleTree.insertLeaves([cmt]);

    // UID for ERC1155 (consistent with contract)
    const sortCommitment = commitment.calculateERC1155Commitment(
      nft1155.address,
      TOKEN_ID,
    );

    // Keys for swap participants
    const bobTokenKey = utils.getKeyPair();
    const bobChangeKey = utils.getKeyPair();
    const alicePaymentKey = utils.getKeyPair();

    // Prepare commitments
    // eslint-disable-next-line max-len
    const tokenCommitment = utils.getCommitment(TOKEN_AMOUNT, bobTokenKey.publicKey, sortCommitment);
    const paymentAmount = ethers.utils.parseEther('15').toBigInt();
    const changeAmount = depositAmount * 2n - paymentAmount;
    const paymentCommitment = utils.getCommitment(paymentAmount, alicePaymentKey.publicKey, 0);

    // Generate JoinSplit proof for ERC1155 transfer (Alice -> Bob)
    const erc1155Params = await prover.generateProof(
      paymentCommitment,
      [TOKEN_AMOUNT, 0n],
      [tokenKeyDeposit, utils.getKeyPair()],
      [TOKEN_AMOUNT, 0n],
      [bobTokenKey, utils.getKeyPair()],
      sortCommitment,
      merkleTree,
      true,
    );

    // Generate JoinSplit proof for ETH transfer (Bob -> Alice with change)
    const ethParams = await prover.generateProof(
      tokenCommitment,
      [depositAmount, depositAmount],
      fundKeys,
      [paymentAmount, changeAmount],
      [alicePaymentKey, bobChangeKey],
      0,
      merkleTree,
      true,
    );

    // Execute swap
    tx = await wsgm.swapERC1155AndETH(
      erc1155Params,
      ethParams,
      nft1155.address,
      TOKEN_ID,
      alice.address,
      bob.address,
    );

    const commitments = [...erc1155Params.commitments, ...ethParams.commitments];
    merkleTree.insertLeaves(commitments);

    // Alice withdraws the payment
    const dummyKey = utils.getKeyPair();
    const aliceWithdrawProof = await prover.generateProof(
      0n,
      [paymentAmount, 0n],
      [alicePaymentKey, dummyKey],
      [paymentAmount, 0n],
      [{ publicKey: BigInt(alice.address) }, dummyKey],
      0,
      merkleTree,
      true,
    );

    await wsgmAlice.withdrawFunds(paymentAmount, alice.address, aliceWithdrawProof);

    // Bob withdraws the ERC1155 tokens
    const bobWithdrawProof = await prover.generateProof(
      0n,
      [TOKEN_AMOUNT, 0n],
      [bobTokenKey, utils.getKeyPair()],
      [TOKEN_AMOUNT, 0n],
      [{ publicKey: BigInt(bob.address) }, utils.getKeyPair()],
      sortCommitment,
      merkleTree,
      true,
    );

    await wsgmBob.withdrawERC1155(
      nft1155.address,
      TOKEN_ID,
      TOKEN_AMOUNT,
      bob.address,
      bobWithdrawProof,
    );
  });
});
