
pragma solidity ^0.8.0;

import {ERC1155} from "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol"; // Optional: for access control

/// @title ERC1155 NFT Contract
/// @notice Supports minting multiple token types (including 1/1 NFTs and fungible tokens).
contract NFT1155 is ERC1155, Ownable {
    /// @notice Contract constructor.
    /// @dev Sets the base URI for token metadata (e.g., "ipfs://..." or "https://example.com/tokens/{id}.json").
    /// @param uri The base URI string.
    constructor(string memory uri) ERC1155(uri) {}

    /// @notice Mints a specified amount of a token ID to a recipient.
    /// @dev Only callable by the owner to prevent abuse.
    /// @param to The address receiving the tokens.
    /// @param id The token ID to mint.
    /// @param amount The quantity to mint (1 for NFT, >1 for fungible tokens).
    function mint(address to, uint256 id, uint256 amount) external onlyOwner {
        _mint(to, id, amount, "");
    }

    /// @notice Batch mints multiple token types.
    /// @param to The address receiving the tokens.
    /// @param ids An array of token IDs to mint.
    /// @param amounts An array of corresponding amounts to mint.
    function mintBatch(address to, uint256[] calldata ids, uint256[] calldata amounts) external onlyOwner {
        _mintBatch(to, ids, amounts, "");
    }
}