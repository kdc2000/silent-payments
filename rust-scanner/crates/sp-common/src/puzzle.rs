//! Puzzle hash computation from public key via StandardArgs.

use chia_bls::PublicKey;
use chia_puzzle_types::DeriveSynthetic;
use chia_puzzle_types::standard::StandardArgs;
use clvm_utils::TreeHash;

/// Compute the standard puzzle hash for a given public key.
///
/// Derives the synthetic public key and uses StandardArgs::curry_tree_hash
/// to compute the puzzle hash directly from the tree structure (no CLVM
/// serialization needed).
pub fn puzzle_hash_for_pk(pk: &PublicKey) -> [u8; 32] {
    let synthetic_pk = pk.derive_synthetic();
    let tree_hash: TreeHash = StandardArgs::curry_tree_hash(synthetic_pk);
    tree_hash.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_puzzle_hash_tv1() {
        // One-time PK from test vector 1
        let pk_bytes: [u8; 48] = hex::decode(
            "a88fd29dd2165432a0f6376844519d8f0a81f0377fa8775c5e996d7d2140b10cbb2c92532da2eda54c5451126a7b2547"
        ).unwrap().try_into().unwrap();
        let pk = PublicKey::from_bytes(&pk_bytes).unwrap();
        let ph = puzzle_hash_for_pk(&pk);
        assert_eq!(
            hex::encode(ph),
            "c634e0e39d1eac60ca7c7b04b8a91ab9f045c44f5bc5555d91f115d0861789db"
        );
    }
}
