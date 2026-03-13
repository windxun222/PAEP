
pragma solidity ^0.8.0;
pragma abicoder v2;
import "hardhat/console.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import {IERC1155} from "@openzeppelin/contracts/token/ERC1155/IERC1155.sol";
import {VerifyingKey, SnarkProof, SNARK_SCALAR_FIELD, OwnershipTransaction, JoinSplitTransaction} from "./Globals.sol";
import {PoseidonT3} from "./Poseidon.sol";
import {PoseidonT4} from "./Poseidon.sol";
import {Verifier} from "./Verifier.sol";
import {Commitments} from "./Commitments.sol";

/// @title PAEA Core Contract
/// @notice Combines Commitments, Verifier, and token receivers to enable private transfers of ETH, ERC721, and ERC1155.
contract PAEA is Commitments, Verifier, IERC721Receiver, IERC1155Receiver {
    /// @notice Emitted when a nullifier is used, preventing double-spending.
    /// @param nullifier The nullifier that was marked as used.
    event Nullifier(uint256 indexed nullifier);

    /// @notice Emitted when a new commitment is inserted into the Merkle tree.
    /// @param commitment The new commitment hash.
    event Commitment(uint256 indexed commitment);

    /// @notice Emitted after a batch payment is processed.
    /// @param payer Address that initiated the batch payment.
    /// @param tokenContract Address of the token contract (zero address for ETH).
    /// @param tokenId Token identifier (0 for ETH or fungible tokens).
    /// @param totalAmount Total amount transferred in the batch.
    event BatchPayment(address indexed payer, address tokenContract, uint256 tokenId, uint256 totalAmount);

    /// @notice ERC721 token receiver hook.
    /// @return The function selector for ERC721Receiver.
    function onERC721Received(address, address, uint256, bytes calldata) external pure override returns (bytes4) {
        return this.onERC721Received.selector;
    }

    /// @notice ERC1155 token receiver hook.
    /// @return The function selector for ERC1155Receiver.
    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure override returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    /// @notice ERC1155 batch token receiver hook.
    /// @return The function selector for ERC1155BatchReceiver.
    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata) external pure override returns (bytes4) {
        return this.onERC1155BatchReceived.selector;
    }

    /// @notice Checks if the contract supports a given interface.
    /// @param interfaceId The interface identifier.
    /// @return True if the interface is supported.
    function supportsInterface(bytes4 interfaceId) public pure override returns (bool) {
        return interfaceId == type(IERC721Receiver).interfaceId || interfaceId == type(IERC1155Receiver).interfaceId;
    }

    /// @notice Initializes the contract with tree depth and verifying keys.
    /// @param _treeDepth The depth of the Merkle tree.
    /// @param _vk Array of two verifying keys (JoinSplit and Ownership circuits).
    function initializePAEA(uint256 _treeDepth, VerifyingKey[2] calldata _vk) external {
        Commitments.initializeCommitments(_treeDepth);
        Verifier.initializeVerifier(_vk);
    }

    /// @notice Deposits ETH into the private system.
    /// @param _publicKey The recipient's public key (used to derive the commitment).
    function depositFunds(uint256 _publicKey) external payable {
        uint256 commitment = PoseidonT4.poseidon([msg.value, _publicKey, 0]);
        uint256[] memory leaves = new uint256[](1);
        leaves[0] = commitment;
        Commitments.insertLeaves(leaves);
        emit Commitment(commitment);
    }

    /// @notice Deposits an ERC721 NFT into the private system.
    /// @param _id The token ID.
    /// @param _nftContract The ERC721 contract address.
    /// @param _publicKey The recipient's public key.
    function depositNFT(uint256 _id, IERC721 _nftContract, uint256 _publicKey) external {
        _nftContract.transferFrom(msg.sender, address(this), _id);
        uint256 uid = uint256(keccak256(abi.encodePacked(_id, address(_nftContract)))) % SNARK_SCALAR_FIELD;
        uint256 commitment = PoseidonT4.poseidon([uid, _publicKey, 0]);
        uint256[] memory leaves = new uint256[](1);
        leaves[0] = commitment;
        Commitments.insertLeaves(leaves);
        emit Commitment(commitment);
    }

    /// @notice Withdraws ETH from the private system.
    /// @param _amount Amount to withdraw.
    /// @param _recipient Address to receive the ETH.
    /// @param _tx JoinSplit transaction containing proof and public inputs.
    function withdrawFunds(uint256 _amount, address _recipient, JoinSplitTransaction calldata _tx) external {
        uint256 commitment = PoseidonT4.poseidon([_amount, uint256(uint160(_recipient)), 0]);
        require(commitment == _tx.commitments[0], "Invalid opening");
        require(Commitments.rootHistory[_tx.treeNumber][_tx.merkleRoot], "Invalid Merkle root");
        require(!Commitments.nullifiers[_tx.treeNumber][_tx.nullifiers[0]], "Nullifier used");
        require(!Commitments.nullifiers[_tx.treeNumber][_tx.nullifiers[1]], "Nullifier used");
        require(Verifier.verifyJoinSplitProof(_tx), "Invalid proof");

        uint256[] memory leaves = new uint256[](1);
        leaves[0] = _tx.commitments[1];
        Commitments.insertLeaves(leaves);

        Commitments.nullifiers[_tx.treeNumber][_tx.nullifiers[0]] = true;
        Commitments.nullifiers[_tx.treeNumber][_tx.nullifiers[1]] = true;
        payable(_recipient).transfer(_amount);
    }

    /// @notice Withdraws an ERC721 NFT from the private system.
    /// @param _id The token ID.
    /// @param _nftContract The ERC721 contract address.
    /// @param _recipient Address to receive the NFT.
    /// @param _tx Ownership transaction containing proof and public inputs.
    function withdrawNFT(uint256 _id, IERC721 _nftContract, address _recipient, OwnershipTransaction calldata _tx) external {
        uint256 uid = uint256(keccak256(abi.encodePacked(_id, address(_nftContract)))) % SNARK_SCALAR_FIELD;
        uint256 commitment = PoseidonT4.poseidon([uid, uint256(uint160(_recipient)), 0]);
        require(commitment == _tx.commitment, "Invalid opening");
        require(Commitments.rootHistory[_tx.treeNumber][_tx.merkleRoot], "Invalid Merkle root");
        require(!Commitments.nullifiers[_tx.treeNumber][_tx.nullifier], "Nullifier used");
        require(Verifier.verifyOwnershipProof(_tx), "Invalid proof");

        Commitments.nullifiers[_tx.treeNumber][_tx.nullifier] = true;
        _nftContract.transferFrom(address(this), _recipient, _id);
    }

    /// @notice Swaps an NFT (via Ownership transaction) with value (via JoinSplit transaction).
    /// @param _js JoinSplit transaction representing the value transfer.
    /// @param _nft Ownership transaction representing the NFT transfer.
    function swap(JoinSplitTransaction calldata _js, OwnershipTransaction calldata _nft) external {
        require(_js.message == _nft.commitment, "Message mismatch");
        require(_nft.message == _js.commitments[0], "Message mismatch");
        require(Commitments.rootHistory[_js.treeNumber][_js.merkleRoot], "Invalid root");
        require(Commitments.rootHistory[_nft.treeNumber][_nft.merkleRoot], "Invalid root");
        require(!Commitments.nullifiers[_js.treeNumber][_js.nullifiers[0]], "Nullifier used");
        require(!Commitments.nullifiers[_js.treeNumber][_js.nullifiers[1]], "Nullifier used");
        require(!Commitments.nullifiers[_nft.treeNumber][_nft.nullifier], "Nullifier used");
        require(Verifier.verifyJoinSplitProof(_js), "Invalid proof");
        require(Verifier.verifyOwnershipProof(_nft), "Invalid proof");

        uint256[] memory leaves = new uint256[](3);
        leaves[0] = _js.commitments[0];
        leaves[1] = _js.commitments[1];
        leaves[2] = _nft.commitment;
        Commitments.insertLeaves(leaves);

        Commitments.nullifiers[_js.treeNumber][_js.nullifiers[0]] = true;
        Commitments.nullifiers[_js.treeNumber][_js.nullifiers[1]] = true;
        Commitments.nullifiers[_nft.treeNumber][_nft.nullifier] = true;
    }

    /// @notice Deposits ERC1155 tokens into the private system.
    /// @param _tokenContract The ERC1155 contract address.
    /// @param _id The token ID.
    /// @param _amount The amount to deposit.
    /// @param _publicKey The recipient's public key.
    function depositERC1155(IERC1155 _tokenContract, uint256 _id, uint256 _amount, uint256 _publicKey) external {
        _tokenContract.safeTransferFrom(msg.sender, address(this), _id, _amount, "");
        uint256 tokenUID = uint256(keccak256(abi.encodePacked(address(_tokenContract), _id))) % SNARK_SCALAR_FIELD;
        uint256 commitment = PoseidonT4.poseidon([_amount, _publicKey, tokenUID]);
        uint256[] memory leaves = new uint256[](1);
        leaves[0] = commitment;
        Commitments.insertLeaves(leaves);
        emit Commitment(commitment);
    }

    /// @notice Withdraws ERC1155 tokens from the private system.
    /// @param _tokenContract The ERC1155 contract address.
    /// @param _id The token ID.
    /// @param _amount The amount to withdraw.
    /// @param _recipient Address to receive the tokens.
    /// @param _tx JoinSplit transaction containing proof and public inputs.
    function withdrawERC1155(
        IERC1155 _tokenContract,
        uint256 _id,
        uint256 _amount,
        address _recipient,
        JoinSplitTransaction calldata _tx
    ) external {
        uint256 tokenUID = uint256(keccak256(abi.encodePacked(address(_tokenContract), _id))) % SNARK_SCALAR_FIELD;
        uint256 commitment = PoseidonT4.poseidon([_amount, uint256(uint160(_recipient)), tokenUID]);
        require(commitment == _tx.commitments[0], "Invalid opening");
        require(Commitments.rootHistory[_tx.treeNumber][_tx.merkleRoot], "Invalid root");
        require(!Commitments.nullifiers[_tx.treeNumber][_tx.nullifiers[0]], "Nullifier used");
        require(!Commitments.nullifiers[_tx.treeNumber][_tx.nullifiers[1]], "Nullifier used");
        require(Verifier.verifyJoinSplitProof(_tx), "Invalid proof");

        uint256[] memory leaves = new uint256[](1);
        leaves[0] = _tx.commitments[1];
        Commitments.insertLeaves(leaves);

        Commitments.nullifiers[_tx.treeNumber][_tx.nullifiers[0]] = true;
        Commitments.nullifiers[_tx.treeNumber][_tx.nullifiers[1]] = true;
        _tokenContract.safeTransferFrom(address(this), _recipient, _id, _amount, "");
    }

    /// @notice Swaps ERC1155 tokens with ETH via two JoinSplit transactions.
    /// @param _erc1155Tx JoinSplit transaction representing the ERC1155 transfer.
    /// @param _ethTx JoinSplit transaction representing the ETH transfer.
    /// @param _tokenContract The ERC1155 contract address.
    /// @param _tokenId The token ID.
    /// @param _ethRecipient Address to receive ETH.
    /// @param _tokenRecipient Address to receive ERC1155 tokens.
    function swapERC1155AndETH(
        JoinSplitTransaction calldata _erc1155Tx,
        JoinSplitTransaction calldata _ethTx,
        IERC1155 _tokenContract,
        uint256 _tokenId,
        address _ethRecipient,
        address _tokenRecipient
    ) external {
        require(_erc1155Tx.message == _ethTx.commitments[0], "Message mismatch");
        require(_ethTx.message == _erc1155Tx.commitments[0], "Message mismatch");
        require(Commitments.rootHistory[_erc1155Tx.treeNumber][_erc1155Tx.merkleRoot], "Invalid root");
        require(Commitments.rootHistory[_ethTx.treeNumber][_ethTx.merkleRoot], "Invalid root");
        require(!Commitments.nullifiers[_erc1155Tx.treeNumber][_erc1155Tx.nullifiers[0]], "Nullifier used");
        require(!Commitments.nullifiers[_erc1155Tx.treeNumber][_erc1155Tx.nullifiers[1]], "Nullifier used");
        require(!Commitments.nullifiers[_ethTx.treeNumber][_ethTx.nullifiers[0]], "Nullifier used");
        require(!Commitments.nullifiers[_ethTx.treeNumber][_ethTx.nullifiers[1]], "Nullifier used");
        require(Verifier.verifyJoinSplitProof(_erc1155Tx), "Invalid proof");
        require(Verifier.verifyJoinSplitProof(_ethTx), "Invalid proof");

        uint256[] memory leaves = new uint256[](4);
        leaves[0] = _erc1155Tx.commitments[0];
        leaves[1] = _erc1155Tx.commitments[1];
        leaves[2] = _ethTx.commitments[0];
        leaves[3] = _ethTx.commitments[1];
        Commitments.insertLeaves(leaves);

        Commitments.nullifiers[_erc1155Tx.treeNumber][_erc1155Tx.nullifiers[0]] = true;
        Commitments.nullifiers[_erc1155Tx.treeNumber][_erc1155Tx.nullifiers[1]] = true;
        Commitments.nullifiers[_ethTx.treeNumber][_ethTx.nullifiers[0]] = true;
        Commitments.nullifiers[_ethTx.treeNumber][_ethTx.nullifiers[1]] = true;
    }

    /// @notice Parameters for batchPayERC1155.
    struct BatchPayParams {
        IERC1155 tokenContract; // The ERC1155 contract address.
        uint256 id;             // Token ID.
        uint256[] amounts;      // Amounts: first element is total, subsequent are per-recipient amounts.
        uint256[] publicKeys;   // Public keys for each recipient (must match amounts length).
        JoinSplitTransaction tx; // JoinSplit transaction for the batch payment.
    }

    /// @notice Processes a batch payment of ERC1155 tokens.
    /// @param _params BatchPayParams structure.
    function batchPayERC1155(BatchPayParams calldata _params) external {
        require(_params.amounts.length == _params.publicKeys.length, "Array mismatch");
        uint256 totalAmount = 0;
        for (uint i = 1; i < _params.amounts.length; i++) {
            totalAmount += _params.amounts[i];
        }
        require(totalAmount == _params.amounts[0], "Amount mismatch");

        uint256 tokenUID = uint256(keccak256(abi.encodePacked(address(_params.tokenContract), _params.id))) % SNARK_SCALAR_FIELD;

        uint256 RCmt1 = uint256(keccak256(abi.encodePacked(_params.publicKeys))) % SNARK_SCALAR_FIELD;
        uint256 RCmt2 = uint256(keccak256(abi.encodePacked(_params.amounts))) % SNARK_SCALAR_FIELD;
        uint256 RCmt = uint256(keccak256(abi.encodePacked(RCmt1, RCmt2))) % SNARK_SCALAR_FIELD;

        uint256 calculatedCommitment = PoseidonT4.poseidon([totalAmount, RCmt, tokenUID]);
        require(calculatedCommitment == _params.tx.commitments[0], "Invalid opening");
        require(Commitments.rootHistory[_params.tx.treeNumber][_params.tx.merkleRoot], "Invalid root");
        require(!Commitments.nullifiers[_params.tx.treeNumber][_params.tx.nullifiers[0]], "Nullifier used");
        require(!Commitments.nullifiers[_params.tx.treeNumber][_params.tx.nullifiers[1]], "Nullifier used");
        require(Verifier.verifyJoinSplitProof(_params.tx), "Invalid proof");

        Commitments.nullifiers[_params.tx.treeNumber][_params.tx.nullifiers[0]] = true;
        Commitments.nullifiers[_params.tx.treeNumber][_params.tx.nullifiers[1]] = true;

        uint256 numRecipients = _params.amounts.length;
        uint256[] memory newCommitments = new uint256[](numRecipients);
        for (uint i = 1; i < numRecipients; i++) {
            uint256 commitment = PoseidonT4.poseidon([_params.amounts[i], _params.publicKeys[i], tokenUID]);
            newCommitments[i - 1] = commitment;
            emit Commitment(commitment);
        }
        newCommitments[numRecipients - 1] = _params.tx.commitments[1];
        emit Commitment(_params.tx.commitments[1]);
        Commitments.insertLeaves(newCommitments);

        emit BatchPayment(msg.sender, address(_params.tokenContract), _params.id, totalAmount);
    }

    /// @notice Parameters for batchPayETH.
    struct BatchPayETHParams {
        uint256[] amounts;      // Amounts: first element is total, subsequent are per-recipient amounts.
        uint256[] publicKeys;   // Public keys for each recipient.
        JoinSplitTransaction tx; // JoinSplit transaction for the batch payment.
    }

    /// @notice Processes a batch payment of ETH.
    /// @param _params BatchPayETHParams structure.
    function batchPayETH(BatchPayETHParams calldata _params) external payable {
        require(_params.amounts.length == _params.publicKeys.length, "Array mismatch");
        uint256 totalAmount = 0;
        for (uint i = 1; i < _params.amounts.length; i++) {
            totalAmount += _params.amounts[i];
        }
        require(totalAmount == _params.amounts[0], "Amount mismatch");
        uint256 RCmt1 = uint256(keccak256(abi.encodePacked(_params.publicKeys))) % SNARK_SCALAR_FIELD;
        uint256 RCmt2 = uint256(keccak256(abi.encodePacked(_params.amounts))) % SNARK_SCALAR_FIELD;
        uint256 RCmt = uint256(keccak256(abi.encodePacked(RCmt1, RCmt2))) % SNARK_SCALAR_FIELD;
        uint256 calculatedCommitment = PoseidonT4.poseidon([totalAmount, RCmt, 0]);

        require(calculatedCommitment == _params.tx.commitments[0], "Invalid opening");
        require(Commitments.rootHistory[_params.tx.treeNumber][_params.tx.merkleRoot], "Invalid root");
        require(!Commitments.nullifiers[_params.tx.treeNumber][_params.tx.nullifiers[0]], "Nullifier used");
        require(!Commitments.nullifiers[_params.tx.treeNumber][_params.tx.nullifiers[1]], "Nullifier used");
        require(Verifier.verifyJoinSplitProof(_params.tx), "Invalid proof");

        Commitments.nullifiers[_params.tx.treeNumber][_params.tx.nullifiers[0]] = true;
        Commitments.nullifiers[_params.tx.treeNumber][_params.tx.nullifiers[1]] = true;

        uint256 numRecipients = _params.amounts.length;
        uint256[] memory newCommitments = new uint256[](numRecipients);
        for (uint i = 1; i < numRecipients; i++) {
            uint256 commitment = PoseidonT4.poseidon([_params.amounts[i], _params.publicKeys[i], 0]);
            newCommitments[i - 1] = commitment;
            emit Commitment(commitment);
        }
        newCommitments[numRecipients - 1] = _params.tx.commitments[1];
        emit Commitment(_params.tx.commitments[1]);
        Commitments.insertLeaves(newCommitments);

        emit BatchPayment(msg.sender, address(0), 0, totalAmount);
    }
}