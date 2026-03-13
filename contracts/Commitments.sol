
pragma solidity ^0.8.0;
pragma abicoder v2; // Enable struct parameter support

import { SNARK_SCALAR_FIELD } from "./Globals.sol"; // Import zero-knowledge proof related constants
import { PoseidonT3 } from "./Poseidon.sol";        // Zero-knowledge proof friendly hash function

contract Commitments {
    // State variables ==============================================================
    
    /// @dev Double-spend protection: records used nullifiers per tree to prevent double-spending.
    mapping(uint256 => mapping(uint256 => bool)) public nullifiers;
    
    /// @dev Depth of the Merkle tree.
    uint256 internal treeDepth;

    /// @dev Initial zero value for leaves.
    uint256 public constant ZERO_VALUE = uint256(keccak256("Aegis")) % SNARK_SCALAR_FIELD;

    /// @dev Index for the next leaf insertion.
    uint256 internal nextLeafIndex;

    /// @dev Current Merkle root hash.
    uint256 public merkleRoot;

    /// @dev Initial root of a new tree (all-zero tree).
    uint256 private newTreeRoot;

    /// @dev Current tree number, incremented when tree is full.
    uint256 public treeNumber;

    // Tree auxiliary variables
    /// @dev Stores zero hashes for each level.
    uint256[] public zeros;

    /// @dev Records filled subtree hashes per level.
    uint256[] private filledSubTrees;

    /// @dev History: stores valid root hashes for each tree number.
    mapping(uint256 => mapping(uint256 => bool)) public rootHistory;

    // Initialization ============================================================
    
    /// @notice Initializes the Merkle tree structure.
    /// @param _treeDepth Sets the depth of the Merkle tree.
    function initializeCommitments(uint256 _treeDepth) internal {
        treeDepth = _treeDepth;
        
        // Initialize tree structure arrays
        filledSubTrees = new uint256[](treeDepth);
        zeros = new uint256[](treeDepth);
        
        // Compute zero hashes for each level
        zeros[0] = ZERO_VALUE;
        uint256 currentZero = ZERO_VALUE;
        for (uint256 i = 0; i < treeDepth; i++) {
            zeros[i] = currentZero;
            // Recursively compute: H(zero, zero)
            currentZero = hashLeftRight(currentZero, currentZero);
        }
        
        // Set initial tree root (all-zero tree)
        newTreeRoot = merkleRoot = currentZero;
        // Record initial root in history
        rootHistory[treeNumber][currentZero] = true;
    }

    // Hash functions ==============================================================
    
    /// @notice Computes the Poseidon hash of two nodes.
    /// @dev Used to build the Merkle tree.
    function hashLeftRight(uint256 _left, uint256 _right) public pure returns (uint256) {
        return PoseidonT3.poseidon([_left, _right]);
    }

    // Core functions ==============================================================
    
    /// @notice Inserts new leaf hashes into the Merkle tree.
    /// @dev Implements incremental Merkle tree update algorithm.
    /// @param _leafHashes Array of leaf hashes to insert.
    function insertLeaves(uint256[] memory _leafHashes) internal {
        uint256 count = _leafHashes.length;
        
        // Check if current tree is full (capacity = 2^treeDepth)
        if ((nextLeafIndex + count) >= (2 ** treeDepth)) {
            newTree(); // Create a new tree
        }
        
        uint256 levelInsertionIndex = nextLeafIndex;
        nextLeafIndex += count; // Update leaf index

        // Process level by level, updating from leaf layer upwards
        uint256 nextLevelHashIndex;
        uint256 nextLevelStartIndex;
        
        for (uint256 level = 0; level < treeDepth; level++) {
            nextLevelStartIndex = levelInsertionIndex >> 1; // Compute start index for next level
            
            uint256 insertionElement = 0;
            
            // Handle odd index (needs to combine with stored node)
            if (levelInsertionIndex % 2 == 1) {
                nextLevelHashIndex = (levelInsertionIndex >> 1) - nextLevelStartIndex;
                
                // Combine: H(stored node, new node)
                _leafHashes[nextLevelHashIndex] = hashLeftRight(
                    filledSubTrees[level], 
                    _leafHashes[insertionElement]
                );
                
                insertionElement += 1;
                levelInsertionIndex += 1;
            }
            
            // Process remaining nodes in pairs
            for (insertionElement; insertionElement < count; insertionElement += 2) {
                uint256 right;
                
                // Check if there is a paired node
                if (insertionElement < count - 1) {
                    right = _leafHashes[insertionElement + 1];
                } else {
                    // Use zero value if no paired node
                    right = zeros[level];
                }
                
                // Record the last filled node of the current level
                if (insertionElement == count - 1 || insertionElement == count - 2) {
                    filledSubTrees[level] = _leafHashes[insertionElement];
                }
                
                // Compute index for next level
                nextLevelHashIndex = (levelInsertionIndex >> 1) - nextLevelStartIndex;
                
                // Compute hash of node pair: H(left, right)
                _leafHashes[nextLevelHashIndex] = hashLeftRight(
                    _leafHashes[insertionElement], 
                    right
                );
                
                levelInsertionIndex += 2;
            }
            
            // Move to next level
            levelInsertionIndex = nextLevelStartIndex;
            count = nextLevelHashIndex + 1;
        }
        
        // Update and record new Merkle root
        merkleRoot = _leafHashes[0];
        rootHistory[treeNumber][merkleRoot] = true;
    }

    /// @notice Creates a new empty Merkle tree.
    function newTree() internal {
        merkleRoot = newTreeRoot; // Reset to all-zero tree root
        nextLeafIndex = 0;        // Reset leaf index
        treeNumber++;             // Increment tree number
        
        // Record initial root of the new tree
        rootHistory[treeNumber][merkleRoot] = true;
    }
}