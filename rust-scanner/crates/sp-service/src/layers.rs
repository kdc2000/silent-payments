//! Eligible spends inside CAT layers (CHIP-0057 "Extension to CATs",
//! "Eligible CAT Spends").
//!
//! [`eligible_spend`] is the CHIP's procedure eligible_spend, which replaces
//! the procedure of Recognizing an Eligible Spend: it returns the pair (A, W)
//! of the spend's key and its wrapper for exactly three shapes of puzzle, the
//! CHIP's closed list:
//!
//! 1. the standard puzzle, bare: (A, none);
//! 2. `cat_v2` around the standard puzzle: (A, (asset_id, none));
//! 3. `cat_v2` around the CHIP-0038 revocation layer, spent on the holder's
//!    path, the revealed holder puzzle being the standard puzzle:
//!    (A, (asset_id, hidden_ph)).
//!
//! A is always the synthetic public key of the standard puzzle, read by
//! [`crate::pk_extractor::extract_synthetic_pk`]. Every other spend (a CAT
//! inside a CAT, a CAT around an offer's settlement coin, a revocable CAT
//! spent through the issuer's hidden path, ...) is not eligible.
//!
//! Matching is exact at every layer, as the CHIP requires: the module's tree
//! hash, the exact curried arguments (typed uncurry, 32-byte atoms, exact
//! arity) and the tree hash of the whole layer. A puzzle that only looks like
//! one of these layers contributes no key to a spend group. The structure
//! follows `bin/sp_census.rs` (`CatLayer`, `examine_spend`), but not its
//! module-hash-only matching.
//!
//! [`coin_wrapper`] gives the wrapper every exact `cat_v2` spend adds to its
//! block's wrapper list, whether or not the spend is eligible ("Wrapper List
//! of a Block").
//!
//! Nothing here panics or unwraps on block data: every failed step returns
//! `None`.

use chia_bls::PublicKey;
use chia_protocol::{Bytes32, CoinSpend};
use chia_puzzle_types::cat::CatArgs;
use clvm_traits::{destructure_curried_args, match_curried_args, FromClvm};
use clvm_utils::{tree_hash, CurriedProgram};
use clvmr::serde::node_from_bytes;
use clvmr::{Allocator, NodePtr, SExp};
use sp_common::{Wrapper, CAT_MOD_HASH, REVOCATION_MOD_HASH};

use crate::pk_extractor::extract_synthetic_pk;

/// eligible_spend of a coin spend: (A, W) for the three eligible shapes, else
/// `None` (see the module documentation).
pub fn eligible_spend(coin_spend: &CoinSpend) -> Option<(PublicKey, Option<Wrapper>)> {
    let mut a = Allocator::new();
    let puzzle = node_from_bytes(&mut a, coin_spend.puzzle_reveal.as_ref()).ok()?;
    // A solution that does not deserialize has no holder-path shape; it is
    // only read for the revocable shape.
    let solution = match node_from_bytes(&mut a, coin_spend.solution.as_ref()) {
        Ok(node) => node,
        Err(_) => a.nil(),
    };
    eligible_spend_from_nodes(&a, puzzle, solution)
}

/// eligible_spend over an already deserialized puzzle reveal and solution.
///
/// The CHIP's steps, in its order:
/// 1. the puzzle is the standard puzzle: (its key, none);
/// 2. unless the puzzle is exactly `cat_v2`: none;
/// 3. the CAT's inner puzzle is the standard puzzle: (its key, (asset_id, none));
/// 4. unless the inner puzzle is exactly the revocation layer: none;
/// 5. hidden_ph and inner_ph are its second and third curried arguments;
/// 6. hidden_flag and revealed are the first two elements of the CAT layer's
///    inner solution, the first element of the solution; another shape: none;
/// 7. hidden_flag is not nil (the issuer's hidden path): none;
/// 8. tree_hash(revealed) != inner_ph: none;
/// 9. revealed is the standard puzzle: (its key, (asset_id, hidden_ph));
/// 10. otherwise none.
pub fn eligible_spend_from_nodes(
    a: &Allocator,
    puzzle: NodePtr,
    solution: NodePtr,
) -> Option<(PublicKey, Option<Wrapper>)> {
    // (1) The bare standard puzzle.
    if let Some(pk) = extract_synthetic_pk(a, puzzle) {
        return Some((pk, None));
    }
    // (2) Exactly cat_v2.
    let (asset_id, inner) = match_cat(a, puzzle)?;
    // (3) cat_v2 around the standard puzzle.
    if let Some(pk) = extract_synthetic_pk(a, inner) {
        return Some((pk, Some(Wrapper::cat(asset_id))));
    }
    // (4, 5) Exactly the revocation layer.
    let (hidden_ph, inner_ph) = match_revocation(a, inner)?;
    // (6) The holder-path shape of the solution.
    let (hidden_flag, revealed) = holder_path(a, solution)?;
    // (7) nil is the EMPTY atom only: a pair or any non-empty atom (one zero
    // byte included) is the issuer's hidden path.
    if !is_nil(a, hidden_flag) {
        return None;
    }
    // (8) The revealed puzzle is the one the layer committed to.
    if tree_hash(a, revealed).to_bytes() != inner_ph {
        return None;
    }
    // (9) The revealed puzzle is the standard puzzle; (10) otherwise none.
    let pk = extract_synthetic_pk(a, revealed)?;
    Some((pk, Some(Wrapper::revocable(asset_id, hidden_ph))))
}

/// The wrapper a coin spend adds to its block's wrapper list, or `None` when
/// its puzzle reveal is not exactly `cat_v2` ("Wrapper List of a Block").
pub fn coin_wrapper(coin_spend: &CoinSpend) -> Option<Wrapper> {
    let mut a = Allocator::new();
    let puzzle = node_from_bytes(&mut a, coin_spend.puzzle_reveal.as_ref()).ok()?;
    coin_wrapper_from_node(&a, puzzle)
}

/// Whether a coin detected under `wrapper` has CAT lineage ("Accepting a CAT
/// Output"): `parent_spend`, the coin spend that created it, must have a
/// puzzle reveal that is exactly `cat_v2` with the wrapper's asset ID. A coin
/// with puzzle hash wrap(W, h) that an XCH coin created is still a match at
/// its index k, and is not a payment.
///
/// The check needs the parent's coin spend, which tweak points do not carry.
/// `sp-client` asks the service for the parent's puzzle reveal
/// (`get_puzzle_reveal`), checks it with [`is_spend_of`], and stores a CAT
/// coin only if this holds.
pub fn cat_lineage_holds(wrapper: &Wrapper, parent_spend: &CoinSpend) -> bool {
    coin_wrapper(parent_spend).is_some_and(|parent| parent.asset_id == wrapper.asset_id)
}

/// Whether `coin_spend` names the coin `coin_id` with its real puzzle: the
/// coin's ID is `coin_id`, and the tree hash of the puzzle reveal is the
/// coin's puzzle hash. A puzzle reveal received from another party passes
/// this only if it is the puzzle of that coin, so it can be trusted as far
/// as the coin ID is. The solution is not looked at.
pub fn is_spend_of(coin_spend: &CoinSpend, coin_id: &[u8; 32]) -> bool {
    if <[u8; 32]>::from(coin_spend.coin.coin_id()) != *coin_id {
        return false;
    }
    let mut a = Allocator::new();
    let Ok(puzzle) = node_from_bytes(&mut a, coin_spend.puzzle_reveal.as_ref()) else {
        return false;
    };
    tree_hash(&a, puzzle).to_bytes() == <[u8; 32]>::from(coin_spend.coin.puzzle_hash)
}

/// [`coin_wrapper`] over an already deserialized puzzle reveal: (asset_id,
/// hidden_ph) when the `cat_v2` inner puzzle is exactly the revocation layer,
/// (asset_id, none) for any other inner puzzle.
pub fn coin_wrapper_from_node(a: &Allocator, puzzle: NodePtr) -> Option<Wrapper> {
    let (asset_id, inner) = match_cat(a, puzzle)?;
    Some(Wrapper {
        asset_id,
        hidden_puzzle_hash: match_revocation(a, inner).map(|(hidden, _)| hidden),
    })
}

/// (asset_id, inner puzzle) when `puzzle` is exactly `cat_v2`.
///
/// Its uncurried module has tree hash `CAT_MOD_HASH`; it has exactly three
/// curried arguments, the first equal to `CAT_MOD_HASH`, the second a 32-byte
/// atom asset_id and the third a puzzle inner; and its tree hash equals
/// wrap((asset_id, none), tree_hash(inner)).
fn match_cat(a: &Allocator, puzzle: NodePtr) -> Option<([u8; 32], NodePtr)> {
    let curried = CurriedProgram::<NodePtr, CatArgs<NodePtr>>::from_clvm(a, puzzle).ok()?;
    if tree_hash(a, curried.program).to_bytes() != CAT_MOD_HASH {
        return None;
    }
    if curried.args.mod_hash.to_bytes() != CAT_MOD_HASH {
        return None;
    }
    let asset_id = curried.args.asset_id.to_bytes();
    let inner = curried.args.inner_puzzle;
    let inner_hash = tree_hash(a, inner).to_bytes();
    if tree_hash(a, puzzle).to_bytes() != Wrapper::cat(asset_id).wrap(&inner_hash) {
        return None;
    }
    Some((asset_id, inner))
}

/// (hidden_ph, inner_ph) when `puzzle` is exactly the revocation layer.
///
/// Its uncurried module has tree hash `REVOCATION_MOD_HASH`; it has exactly
/// three curried arguments, each a 32-byte atom, the first equal to
/// `REVOCATION_MOD_HASH`; and its tree hash equals the tree hash of the
/// revocation layer curried with those three atoms.
fn match_revocation(a: &Allocator, puzzle: NodePtr) -> Option<([u8; 32], [u8; 32])> {
    let curried =
        CurriedProgram::<NodePtr, match_curried_args!(Bytes32, Bytes32, Bytes32)>::from_clvm(
            a, puzzle,
        )
        .ok()?;
    if tree_hash(a, curried.program).to_bytes() != REVOCATION_MOD_HASH {
        return None;
    }
    let destructure_curried_args!(mod_hash, hidden, inner) = curried.args;
    if mod_hash.to_bytes() != REVOCATION_MOD_HASH {
        return None;
    }
    let (hidden, inner) = (hidden.to_bytes(), inner.to_bytes());
    // Any asset ID: inner_puzzle_hash depends on the hidden puzzle hash only.
    if tree_hash(a, puzzle).to_bytes() != Wrapper::revocable([0u8; 32], hidden).inner_puzzle_hash(&inner)
    {
        return None;
    }
    Some((hidden, inner))
}

/// (hidden_flag, revealed): the first two elements of the CAT layer's inner
/// solution, which is the first element of the spend's solution.
fn holder_path(a: &Allocator, solution: NodePtr) -> Option<(NodePtr, NodePtr)> {
    let SExp::Pair(inner_solution, _) = a.sexp(solution) else {
        return None;
    };
    let SExp::Pair(hidden_flag, rest) = a.sexp(inner_solution) else {
        return None;
    };
    let SExp::Pair(revealed, _) = a.sexp(rest) else {
        return None;
    };
    Some((hidden_flag, revealed))
}

/// True for the empty atom only (CLVM's nil).
fn is_nil(a: &Allocator, node: NodePtr) -> bool {
    matches!(a.sexp(node), SExp::Atom) && a.atom_len(node) == 0
}

#[cfg(test)]
mod tests {
    //! The CHIP's closed list of eligible spends ("Eligible CAT Spends") and
    //! the wrapper list of a block ("Wrapper List of a Block"), over running
    //! or exactly shaped fixtures. The negatives are those of the reference's
    //! `tests/test_cats.py` and `tests/sim/test_layers.py`.

    use super::*;
    use crate::grouping::{block_wrappers, group_spends};
    use crate::test_support::*;
    use chia_protocol::Program;
    use chia_puzzles::{CAT_PUZZLE, REVOCATION_LAYER, SETTLEMENT_PAYMENT};
    use clvm_traits::{clvm_curried_args, ToClvm};
    use clvmr::serde::node_from_bytes;

    const ASSET: [u8; 32] = [0xa1; 32];

    /// `is_spend_of`: the coin has the ID asked for and the puzzle reveal is
    /// that coin's puzzle. A reveal of another puzzle, a reveal that does not
    /// deserialize and another coin ID all fail.
    #[test]
    fn test_is_spend_of_checks_the_coin_id_and_the_puzzle_reveal() {
        let spend = make_standard_spend([7; 32].into(), synthetic_pk(1), 1_000, &[]);
        let coin_id: [u8; 32] = spend.coin.coin_id().into();
        assert!(is_spend_of(&spend, &coin_id));
        assert!(!is_spend_of(&spend, &[0x11; 32]));

        let other = make_standard_spend([7; 32].into(), synthetic_pk(2), 1_000, &[]);
        let wrong_reveal = CoinSpend::new(spend.coin, other.puzzle_reveal.clone(), spend.solution.clone());
        assert!(!is_spend_of(&wrong_reveal, &coin_id));
        let not_clvm = CoinSpend::new(spend.coin, Program::from(vec![0xff]), spend.solution.clone());
        assert!(!is_spend_of(&not_clvm, &coin_id));

        // The solution plays no part.
        let no_solution = CoinSpend::new(spend.coin, spend.puzzle_reveal.clone(), Program::from(vec![0x80]));
        assert!(is_spend_of(&no_solution, &coin_id));
    }

    /// `cat_lineage_holds`: a cat_v2 parent of the wrapper's asset, with or
    /// without a revocation layer on either side; not a standard-puzzle
    /// parent, and not a cat_v2 parent of another asset.
    #[test]
    fn test_cat_lineage_holds_for_a_cat_parent_of_the_same_asset() {
        let cat = make_cat_spend([7; 32].into(), ASSET, synthetic_pk(1), 1_000, &[create_coin(&[9; 32], 1_000)]);
        let xch = make_standard_spend([7; 32].into(), synthetic_pk(1), 1_000, &[]);
        assert!(cat_lineage_holds(&Wrapper::cat(ASSET), &cat));
        assert!(cat_lineage_holds(&Wrapper::revocable(ASSET, [0x33; 32]), &cat));
        assert!(!cat_lineage_holds(&Wrapper::cat([0xb2; 32]), &cat));
        assert!(!cat_lineage_holds(&Wrapper::cat(ASSET), &xch));
    }
    const ASSET_B: [u8; 32] = [0xb2; 32];
    const HIDDEN: [u8; 32] = [0x99; 32];
    const HIDDEN_LOW: [u8; 32] = [0x55; 32];
    /// The serialized empty list, `()`.
    const NIL: &[u8] = &[0x80];

    fn pp(tag: u8) -> Bytes32 {
        Bytes32::from([tag; 32])
    }

    fn key() -> PublicKey {
        synthetic_pk(41)
    }

    fn pay(amount: u64) -> Vec<Condition> {
        vec![create_coin(&[0x77; 32], amount)]
    }

    /// A revocable CAT of (ASSET, `hidden`) held by `key()`; the holder's
    /// path when `flag` is empty.
    fn revocable(parent: u8, hidden: [u8; 32], flag: &[u8]) -> CoinSpend {
        make_revocable_cat_spend(pp(parent), ASSET, hidden, key(), key(), 1, flag, &pay(1))
    }

    /// A CAT of `asset` around the offer settlement puzzle (not run).
    fn settlement_cat(parent: u8, asset: [u8; 32]) -> CoinSpend {
        let settlement = Program::from(SETTLEMENT_PAYMENT.to_vec());
        make_cat_spend_with_inner(pp(parent), asset, settlement, NIL, 1)
    }

    #[test]
    fn test_eligible_spend_closed_list_shapes() {
        // 1. The bare standard puzzle.
        let xch = make_standard_spend(pp(1), key(), 1, &pay(1));
        assert_eq!(eligible_spend(&xch), Some((key(), None)));
        assert_eq!(coin_wrapper(&xch), None);

        // 2. cat_v2 around the standard puzzle.
        let cat = make_cat_spend(pp(2), ASSET, key(), 1, &pay(1));
        assert_eq!(eligible_spend(&cat), Some((key(), Some(Wrapper::cat(ASSET)))));
        assert_eq!(coin_wrapper(&cat), Some(Wrapper::cat(ASSET)));

        // 3. A revocable CAT on the holder's path: the key is read from the
        // revealed holder puzzle, and its output keeps the revocation layer.
        let w = Wrapper::revocable(ASSET, HIDDEN);
        let p = [0x66u8; 32];
        let rcat =
            make_revocable_cat_spend(pp(3), ASSET, HIDDEN, key(), key(), 5, &[], &[create_coin(&p, 5)]);
        assert_eq!(eligible_spend(&rcat), Some((key(), Some(w))));
        assert_eq!(coin_wrapper(&rcat), Some(w));
        let block = group_spends(1, pp(0), std::slice::from_ref(&rcat));
        assert_eq!(block.groups.len(), 1);
        assert_eq!(block.outputs.len(), 1);
        assert_eq!(block.outputs[0].puzzle_hash.to_bytes(), w.wrap(&p));
        assert_ne!(block.outputs[0].puzzle_hash.to_bytes(), Wrapper::cat(ASSET).wrap(&p));
    }

    #[test]
    fn test_issuer_hidden_path_is_not_eligible() {
        let spend = revocable(4, HIDDEN, &[1]);
        assert_eq!(eligible_spend(&spend), None);
        assert_eq!(coin_wrapper(&spend), Some(Wrapper::revocable(ASSET, HIDDEN)));
    }

    #[test]
    fn test_hidden_flag_zero_byte_is_not_nil() {
        // CLVM's nil is the EMPTY atom; the one-byte atom 0x00 is not nil.
        let spend = revocable(5, HIDDEN, &[0]);
        assert_eq!(eligible_spend(&spend), None);
        assert_eq!(coin_wrapper(&spend), Some(Wrapper::revocable(ASSET, HIDDEN)));
        // The same spend with the empty atom is the holder's path.
        assert!(eligible_spend(&revocable(5, HIDDEN, &[])).is_some());
    }

    #[test]
    fn test_rehashed_holder_puzzle_is_not_eligible() {
        // The revealed puzzle is a standard puzzle, but of another key than
        // the one the layer committed to: its tree hash is not inner_ph.
        let other = synthetic_pk(42);
        let spend =
            make_revocable_cat_spend(pp(6), ASSET, HIDDEN, key(), other, 1, &[], &pay(1));
        assert_eq!(eligible_spend(&spend), None);
        assert_eq!(coin_wrapper(&spend), Some(Wrapper::revocable(ASSET, HIDDEN)));
    }

    #[test]
    fn test_solution_without_holder_shape_is_not_eligible() {
        let spend = revocable(7, HIDDEN, &[]);
        let mut a = Allocator::new();
        let puzzle = node_from_bytes(&mut a, spend.puzzle_reveal.as_ref()).unwrap();
        let holder = node_from_bytes(&mut a, spend.solution.as_ref()).unwrap();
        assert!(eligible_spend_from_nodes(&a, puzzle, holder).is_some());

        // Solution (): no CAT inner solution.
        let nil = a.nil();
        assert_eq!(eligible_spend_from_nodes(&a, puzzle, nil), None);
        // An atom where the CAT inner solution should be.
        let atom = a.new_atom(&[1, 2, 3]).unwrap();
        let sol = a.new_pair(atom, nil).unwrap();
        assert_eq!(eligible_spend_from_nodes(&a, puzzle, sol), None);
        // An inner solution with one element only: no revealed puzzle.
        let one = a.new_pair(nil, nil).unwrap();
        let sol = a.new_pair(one, nil).unwrap();
        assert_eq!(eligible_spend_from_nodes(&a, puzzle, sol), None);
        // A whole solution that is an atom.
        assert_eq!(eligible_spend_from_nodes(&a, puzzle, atom), None);
        // As a coin spend with solution ().
        let bare_solution =
            CoinSpend::new(spend.coin, spend.puzzle_reveal.clone(), Program::from(NIL.to_vec()));
        assert_eq!(eligible_spend(&bare_solution), None);
        assert_eq!(coin_wrapper(&bare_solution), Some(Wrapper::revocable(ASSET, HIDDEN)));
    }

    #[test]
    fn test_cat_inside_cat_is_not_eligible() {
        let inner_cat = cat_puzzle_program(ASSET, &standard_puzzle_program(key()));
        let spend = make_cat_spend_with_inner(pp(8), ASSET, inner_cat, NIL, 1);
        assert_eq!(eligible_spend(&spend), None);
        // The outer layer is an exact cat_v2: it still adds its wrapper.
        assert_eq!(coin_wrapper(&spend), Some(Wrapper::cat(ASSET)));
    }

    #[test]
    fn test_cat_around_settlement_is_not_eligible_but_has_wrapper() {
        let spend = settlement_cat(9, ASSET);
        assert_eq!(eligible_spend(&spend), None);
        assert_eq!(coin_wrapper(&spend), Some(Wrapper::cat(ASSET)));
    }

    #[test]
    fn test_malformed_layers_are_rejected() {
        let mut a = Allocator::new();
        let cat_mod = node_from_bytes(&mut a, &CAT_PUZZLE).unwrap();
        let (standard, std_solution) = standard_puzzle_and_solution(&mut a, key(), &pay(1));
        let nil = a.nil();
        let solution = a.new_pair(std_solution, nil).unwrap();

        // A 31-byte asset ID.
        let short_asset = a.new_atom(&[0xa1; 31]).unwrap();
        let puzzle = CurriedProgram {
            program: cat_mod,
            args: clvm_curried_args!(Bytes32::from(CAT_MOD_HASH), short_asset, standard),
        }
        .to_clvm(&mut a)
        .unwrap();
        assert_eq!(eligible_spend_from_nodes(&a, puzzle, solution), None);
        assert_eq!(coin_wrapper_from_node(&a, puzzle), None);
        let spend = spend_from_nodes(&a, pp(10), 1, puzzle, solution);
        assert_eq!((eligible_spend(&spend), coin_wrapper(&spend)), (None, None));

        // A fourth curried CAT argument.
        let extra = a.new_atom(&[7]).unwrap();
        let puzzle = CurriedProgram {
            program: cat_mod,
            args: clvm_curried_args!(Bytes32::from(CAT_MOD_HASH), Bytes32::from(ASSET), standard, extra),
        }
        .to_clvm(&mut a)
        .unwrap();
        assert_eq!(eligible_spend_from_nodes(&a, puzzle, solution), None);
        assert_eq!(coin_wrapper_from_node(&a, puzzle), None);

        // A first curried argument that is not CAT_MOD_HASH.
        let puzzle = CurriedProgram {
            program: cat_mod,
            args: clvm_curried_args!(Bytes32::from([0x37; 32]), Bytes32::from(ASSET), standard),
        }
        .to_clvm(&mut a)
        .unwrap();
        assert_eq!(eligible_spend_from_nodes(&a, puzzle, solution), None);
        assert_eq!(coin_wrapper_from_node(&a, puzzle), None);

        // A look-alike module with CAT-shaped arguments: its tree hash is not
        // CAT_MOD_HASH.
        let look_alike = a.new_atom(&[1]).unwrap();
        let puzzle = CurriedProgram {
            program: look_alike,
            args: CatArgs::new(ASSET.into(), standard),
        }
        .to_clvm(&mut a)
        .unwrap();
        assert_eq!(eligible_spend_from_nodes(&a, puzzle, solution), None);
        assert_eq!(coin_wrapper_from_node(&a, puzzle), None);

        // A revocation layer with four curried arguments, inside an exact
        // cat_v2: not eligible, and the inner puzzle is not exactly the
        // revocation layer, so the wrapper is (asset_id, none) (CHIP "Wrapper
        // List of a Block").
        let revocation_mod = node_from_bytes(&mut a, &REVOCATION_LAYER).unwrap();
        let std_ph = standard_puzzle_hash(key());
        let four = CurriedProgram {
            program: revocation_mod,
            args: clvm_curried_args!(
                Bytes32::from(REVOCATION_MOD_HASH),
                Bytes32::from(HIDDEN),
                std_ph,
                Bytes32::from([0u8; 32])
            ),
        }
        .to_clvm(&mut a)
        .unwrap();
        let puzzle = CurriedProgram { program: cat_mod, args: CatArgs::new(ASSET.into(), four) }
            .to_clvm(&mut a)
            .unwrap();
        let holder = {
            let tail = a.new_pair(std_solution, nil).unwrap();
            let tail = a.new_pair(standard, tail).unwrap();
            let inner = a.new_pair(nil, tail).unwrap();
            a.new_pair(inner, nil).unwrap()
        };
        assert_eq!(eligible_spend_from_nodes(&a, puzzle, holder), None);
        assert_eq!(coin_wrapper_from_node(&a, puzzle), Some(Wrapper::cat(ASSET)));
    }

    #[test]
    fn test_fixture_puzzle_hashes_equal_wrap() {
        let std_ph = standard_puzzle_hash(key()).to_bytes();
        let cat = make_cat_spend(pp(11), ASSET, key(), 1, &pay(1));
        assert_eq!(cat.coin.puzzle_hash.to_bytes(), Wrapper::cat(ASSET).wrap(&std_ph));
        let rcat = revocable(12, HIDDEN, &[]);
        assert_eq!(
            rcat.coin.puzzle_hash.to_bytes(),
            Wrapper::revocable(ASSET, HIDDEN).wrap(&std_ph)
        );
        // The coin's puzzle hash is the tree hash of its puzzle reveal.
        for spend in [&cat, &rcat] {
            let mut a = Allocator::new();
            let node = node_from_bytes(&mut a, spend.puzzle_reveal.as_ref()).unwrap();
            assert_eq!(tree_hash(&a, node).to_bytes(), spend.coin.puzzle_hash.to_bytes());
        }
    }

    fn json_wrapper(v: &serde_json::Value) -> Option<Wrapper> {
        if v.is_null() {
            None
        } else {
            Some(wrapper_json(v))
        }
    }

    #[test]
    fn test_vector_inputs_are_eligible() {
        let names = [
            "vector_9_cat_payment",
            "vector_10_mixed_xch_cat_group",
            "vector_11_revocable_cat",
            "vector_12_maker_silent_offer",
            "vector_13_taker_silent_offer",
        ];
        let mut seen = 0;
        for name in names {
            let v = vector(name);
            for (i, input) in v["inputs"].as_array().expect("inputs").iter().enumerate() {
                let pk = pk_hex(&input["synthetic_pk"]);
                let wrapper = json_wrapper(&input["wrapper"]);
                let parent = pp(0x20 + i as u8);
                let spend = match wrapper {
                    None => make_standard_spend(parent, pk, 1, &pay(1)),
                    Some(Wrapper { asset_id, hidden_puzzle_hash: None }) => {
                        make_cat_spend(parent, asset_id, pk, 1, &pay(1))
                    }
                    Some(Wrapper { asset_id, hidden_puzzle_hash: Some(hidden) }) => {
                        make_revocable_cat_spend(parent, asset_id, hidden, pk, pk, 1, &[], &pay(1))
                    }
                };
                assert_eq!(eligible_spend(&spend), Some((pk, wrapper)), "{name} input {i}");
                seen += 1;
            }
        }
        assert_eq!(seen, 7, "1 + 2 + 1 + 2 + 1 inputs");
    }

    #[test]
    fn test_vector_11_hidden_path_is_not_eligible() {
        let v = vector("vector_11_revocable_cat");
        assert_eq!(v["negative_controls"]["hidden_path_is_eligible"], false);
        let input = &v["inputs"][0];
        let pk = pk_hex(&input["synthetic_pk"]);
        let w = wrapper_json(&input["wrapper"]);
        let hidden = w.hidden_puzzle_hash.expect("a revocable input");
        let issuer =
            make_revocable_cat_spend(pp(0x30), w.asset_id, hidden, pk, pk, 1, &[1], &pay(1));
        assert_eq!(eligible_spend(&issuer), None);
        assert_eq!(coin_wrapper(&issuer), Some(w));
        let holder =
            make_revocable_cat_spend(pp(0x30), w.asset_id, hidden, pk, pk, 1, &[], &pay(1));
        assert_eq!(eligible_spend(&holder), Some((pk, Some(w))));
    }

    #[test]
    fn test_block_wrappers_chip_order_with_settlement_and_hidden_path() {
        let spends = [
            revocable(0x41, HIDDEN, &[]),                     // (A, H)
            make_cat_spend(pp(0x42), ASSET_B, key(), 1, &pay(1)), // (B)
            settlement_cat(0x43, ASSET),                      // (A), not eligible
            make_standard_spend(pp(0x44), key(), 1, &pay(1)),   // XCH: no wrapper
            revocable(0x45, HIDDEN_LOW, &[]),                 // (A, H_low)
            make_cat_spend(pp(0x46), ASSET_B, key(), 1, &pay(1)), // (B) again
        ];
        assert_eq!(
            block_wrappers(&spends),
            vec![
                Wrapper::cat(ASSET),
                Wrapper::revocable(ASSET, HIDDEN_LOW),
                Wrapper::revocable(ASSET, HIDDEN),
                Wrapper::cat(ASSET_B),
            ]
        );

        // The issuer-path revocable CAT is not eligible but adds (A, H).
        let issuer_only = [
            revocable(0x47, HIDDEN, &[1]),
            make_cat_spend(pp(0x48), ASSET_B, key(), 1, &pay(1)),
            settlement_cat(0x49, ASSET),
        ];
        assert_eq!(
            block_wrappers(&issuer_only),
            vec![Wrapper::cat(ASSET), Wrapper::revocable(ASSET, HIDDEN), Wrapper::cat(ASSET_B)]
        );
    }

    #[test]
    fn test_block_wrappers_of_xch_only_block_is_empty() {
        let spends = [
            make_standard_spend(pp(0x51), key(), 1, &pay(1)),
            make_non_eligible_spend(pp(0x52), 1, &pay(1)),
            make_standard_spend(pp(0x53), synthetic_pk(43), 2, &[create_coin(&[0x78; 32], 2)]),
        ];
        assert_eq!(block_wrappers(&spends), Vec::<Wrapper>::new());
        assert_eq!(block_wrappers(&[]), Vec::<Wrapper>::new());
    }
}
