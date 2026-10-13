use chia_bls::PublicKey;
use chia_protocol::Program;
use chia_puzzle_types::standard::StandardArgs;
use chia_puzzles::P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE_HASH;
use clvm_traits::FromClvm;
use clvm_utils::{tree_hash, CurriedProgram};
use clvmr::{serde::node_from_bytes, Allocator, NodePtr};

/// Extract the synthetic public key from a coin spend's puzzle reveal.
///
/// Attempts to uncurry the puzzle as a standard p2_delegated_puzzle_or_hidden_puzzle.
/// Returns None if the puzzle is non-standard (CAT, NFT, singleton, etc).
///
/// Uses CurriedProgram<NodePtr, StandardArgs>::from_clvm() for type-safe uncurry.
/// StandardArgs.synthetic_key is already the synthetic key (includes hidden puzzle offset).
///
/// Additionally verifies the uncurried program hash matches the known
/// P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE_HASH to avoid false positives from
/// non-standard puzzles that happen to have a single 48-byte curried argument,
/// and that the tree hash of the whole puzzle is that of the standard puzzle
/// curried with the extracted key (CHIP-0057 "Recognizing an Eligible Spend":
/// the exact module, the exact curried argument and the matching tree hash of
/// the whole puzzle), as the reference's `extract_synthetic_pk` does.
pub fn extract_synthetic_pk(a: &Allocator, puzzle_node: NodePtr) -> Option<PublicKey> {
    let curried =
        CurriedProgram::<NodePtr, StandardArgs>::from_clvm(a, puzzle_node).ok()?;
    // Verify the uncurried program is the standard p2 puzzle
    let program_hash = tree_hash(a, curried.program);
    if program_hash != P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE_HASH.into() {
        return None;
    }
    let synthetic_key = curried.args.synthetic_key;
    // The whole puzzle is exactly the standard puzzle with this key.
    if tree_hash(a, puzzle_node) != StandardArgs::curry_tree_hash(synthetic_key) {
        return None;
    }
    Some(synthetic_key)
}

/// Extract synthetic PK from a CoinSpend's puzzle_reveal Program.
/// Convenience wrapper that creates an Allocator and deserializes the program.
pub fn extract_synthetic_pk_from_program(puzzle: &Program) -> Option<PublicKey> {
    let mut a = Allocator::new();
    let node = node_from_bytes(&mut a, puzzle.as_ref()).ok()?;
    extract_synthetic_pk(&a, node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{make_standard_spend, standard_puzzle_and_solution, synthetic_pk};
    use chia_protocol::Bytes32;
    use clvm_traits::{clvm_curried_args, ToClvm};
    use clvmr::serde::node_from_bytes;

    #[test]
    fn test_standard_puzzle_key_is_extracted() {
        let pk = synthetic_pk(61);
        let spend = make_standard_spend(Bytes32::from([6u8; 32]), pk, 1, &[]);
        assert_eq!(extract_synthetic_pk_from_program(&spend.puzzle_reveal), Some(pk));

        let mut a = Allocator::new();
        let (puzzle, _) = standard_puzzle_and_solution(&mut a, pk, &[]);
        assert_eq!(extract_synthetic_pk(&a, puzzle), Some(pk));
    }

    #[test]
    fn test_standard_puzzle_with_extra_argument_is_rejected() {
        let mut a = Allocator::new();
        let p2 = node_from_bytes(&mut a, &chia_puzzles::P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE)
            .unwrap();
        let extra = a.new_atom(&[7]).unwrap();
        let puzzle = CurriedProgram {
            program: p2,
            args: clvm_curried_args!(synthetic_pk(62), extra),
        }
        .to_clvm(&mut a)
        .unwrap();
        assert_eq!(extract_synthetic_pk(&a, puzzle), None);

        // The standard module curried with a key, but a look-alike module.
        let look_alike = a.new_atom(&[1]).unwrap();
        let puzzle = CurriedProgram {
            program: look_alike,
            args: StandardArgs { synthetic_key: synthetic_pk(62) },
        }
        .to_clvm(&mut a)
        .unwrap();
        assert_eq!(extract_synthetic_pk(&a, puzzle), None);
    }
}
