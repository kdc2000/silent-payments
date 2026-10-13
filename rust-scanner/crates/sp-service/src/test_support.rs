//! Test fixtures shared by the sp-service unit tests (`#[cfg(test)]` only).
//!
//! Every spend builder here produces a spend that runs as consensus would run
//! it (the CAT builders assert it with [`run_spend`]): a CAT fixture that does
//! not run yields no conditions, so it would form no edges and create no
//! coins, and a test built on it would prove nothing about grouping.
//!
//! The vectors file is read in place, through a path relative to this crate's
//! manifest (no copy): `tests/data/chip-0057-test_vectors.json`.

use chia_bls::{PublicKey, SecretKey};
use chia_protocol::{Bytes32, Coin, CoinSpend, Program};
use chia_puzzle_types::cat::{CatArgs, CatSolution};
use chia_puzzle_types::standard::StandardArgs;
use chia_puzzle_types::{CoinProof, LineageProof};
use chia_puzzles::{
    CAT_PUZZLE, P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE, REVOCATION_LAYER, SETTLEMENT_PAYMENT,
};
use clvm_traits::{clvm_curried_args, ToClvm};
use clvm_utils::{tree_hash, CurriedProgram};
use clvmr::serde::{node_from_bytes, node_to_bytes};
use clvmr::{Allocator, NodePtr};
use sp_common::{Wrapper, REVOCATION_MOD_HASH, SETTLEMENT_PAYMENTS_HASH};

/// `(opcode, [arg-bytes, ...])`
pub(crate) type Condition = (u16, Vec<Vec<u8>>);

/// Opcode values at or above this are test markers for a NON-canonical
/// two-byte encoding of the low byte: `RAW_TWO_BYTE | 64` is the atom
/// `0x0040`, not the canonical one-byte `0x40`.
pub(crate) const RAW_TWO_BYTE: u16 = 0x8000;

/// Derive a deterministic secret key from a small seed byte. Used directly
/// as a coin's synthetic secret key.
pub(crate) fn synthetic_sk(seed: u8) -> SecretKey {
    SecretKey::from_seed(&[seed; 32])
}

/// Derive a deterministic synthetic public key from a small seed byte.
pub(crate) fn synthetic_pk(seed: u8) -> PublicKey {
    synthetic_sk(seed).public_key()
}

/// Build a CLVM condition list: ((opcode arg1 arg2 ...) ...)
pub(crate) fn build_conditions(a: &mut Allocator, conditions: &[Condition]) -> NodePtr {
    let nil = a.nil();
    let mut cond_list = nil;
    for (opcode, args) in conditions.iter().rev() {
        // Build (opcode arg1 arg2 ...) from the tail back.
        let mut cond = nil;
        for arg in args.iter().rev() {
            let arg_node = a.new_atom(arg).expect("atom");
            cond = a.new_pair(arg_node, cond).expect("pair");
        }
        // Canonical opcode atom: one byte for small opcodes.
        let op_node = if *opcode & RAW_TWO_BYTE != 0 {
            a.new_atom(&[0, (*opcode & 0xff) as u8]).expect("opcode atom")
        } else if *opcode < 256 {
            a.new_atom(&[*opcode as u8]).expect("opcode atom")
        } else {
            a.new_atom(&opcode.to_be_bytes()).expect("opcode atom")
        };
        let cond = a.new_pair(op_node, cond).expect("cond pair");
        cond_list = a.new_pair(cond, cond_list).expect("list pair");
    }
    cond_list
}

/// The standard p2 puzzle currying in `synthetic_key`, and a solution whose
/// delegated puzzle emits exactly `conditions`.
///
/// The standard p2 solution is `(original_public_key delegated_puzzle
/// delegated_solution)`. With `original_public_key = ()` the puzzle takes the
/// delegated-spend branch `(a delegated_puzzle delegated_solution)`, so a
/// delegated puzzle of `(q . conditions)` returns `conditions` verbatim.
pub(crate) fn standard_puzzle_and_solution(
    a: &mut Allocator,
    synthetic_key: PublicKey,
    conditions: &[Condition],
) -> (NodePtr, NodePtr) {
    let p2_node = node_from_bytes(a, &P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE)
        .expect("p2 program deserializes");
    let curried = CurriedProgram {
        program: p2_node,
        args: StandardArgs { synthetic_key },
    };
    let puzzle_node = curried.to_clvm(a).expect("curry standard p2");

    let nil = a.nil();
    let cond_list = build_conditions(a, conditions);
    // delegated_puzzle = (q . conditions) = (1 . conditions)
    let q_node = a.one();
    let delegated_puzzle = a.new_pair(q_node, cond_list).expect("delegated puzzle");
    // solution = (original_public_key=() delegated_puzzle delegated_solution=())
    let sol = a.new_pair(nil, nil).expect("sol3");
    let sol = a.new_pair(delegated_puzzle, sol).expect("sol2");
    let sol = a.new_pair(nil, sol).expect("sol1");
    (puzzle_node, sol)
}

/// Tree hash of the standard puzzle currying in `synthetic_key`.
pub(crate) fn standard_puzzle_hash(synthetic_key: PublicKey) -> Bytes32 {
    StandardArgs::curry_tree_hash(synthetic_key).into()
}

/// Build a standard-p2 spend currying in `synthetic_key` whose delegated
/// puzzle emits exactly `conditions`.
pub(crate) fn make_standard_spend(
    parent_coin_id: Bytes32,
    synthetic_key: PublicKey,
    amount: u64,
    conditions: &[Condition],
) -> CoinSpend {
    let mut a = Allocator::new();
    let (puzzle_node, sol) = standard_puzzle_and_solution(&mut a, synthetic_key, conditions);
    let puzzle_bytes = node_to_bytes(&a, puzzle_node).expect("serialize puzzle");
    let puzzle_hash: Bytes32 = tree_hash(&a, puzzle_node).into();
    let solution_bytes = node_to_bytes(&a, sol).expect("serialize solution");

    let coin = Coin {
        parent_coin_info: parent_coin_id,
        puzzle_hash,
        amount,
    };
    CoinSpend::new(coin, Program::from(puzzle_bytes), Program::from(solution_bytes))
}

/// Build a spend that is NOT an eligible spend: its puzzle is the bare
/// quoted condition list `(q . conditions)` (no standard puzzle, no key),
/// with solution `()`. Running it outputs exactly `conditions`.
pub(crate) fn make_non_eligible_spend(
    parent_coin_id: Bytes32,
    amount: u64,
    conditions: &[Condition],
) -> CoinSpend {
    let mut a = Allocator::new();
    let cond_list = build_conditions(&mut a, conditions);
    let q_node = a.one();
    let puzzle_node = a.new_pair(q_node, cond_list).expect("quoted puzzle");
    let puzzle_bytes = node_to_bytes(&a, puzzle_node).expect("serialize puzzle");
    let puzzle_hash: Bytes32 = tree_hash(&a, puzzle_node).into();
    let nil = a.nil();
    let solution_bytes = node_to_bytes(&a, nil).expect("serialize solution");

    let coin = Coin {
        parent_coin_info: parent_coin_id,
        puzzle_hash,
        amount,
    };
    CoinSpend::new(coin, Program::from(puzzle_bytes), Program::from(solution_bytes))
}

/// Convenience: a single opcode-64 ASSERT_CONCURRENT_SPEND on `asserted`.
pub(crate) fn op64(asserted: &Bytes32) -> Condition {
    (64u16, vec![asserted.as_ref().to_vec()])
}

/// Opcode 64 encoded as the two-byte atom `0x0040`, asserting `asserted`.
pub(crate) fn op64_two_byte(asserted: &Bytes32) -> Condition {
    (RAW_TWO_BYTE | 64, vec![asserted.as_ref().to_vec()])
}

/// CREATE_COIN_ANNOUNCEMENT (opcode 60) of `message`.
pub(crate) fn op60(message: &[u8]) -> Condition {
    (60u16, vec![message.to_vec()])
}

/// ASSERT_COIN_ANNOUNCEMENT (opcode 61) of the announcement ID `id`
/// (sha256(coin_id || message)).
pub(crate) fn op61(id: &[u8; 32]) -> Condition {
    (61u16, vec![id.to_vec()])
}

/// CREATE_PUZZLE_ANNOUNCEMENT (opcode 62) of `message`.
pub(crate) fn op62(message: &[u8]) -> Condition {
    (62u16, vec![message.to_vec()])
}

/// ASSERT_PUZZLE_ANNOUNCEMENT (opcode 63) of the announcement ID `id`
/// (sha256(puzzle_hash || message)).
pub(crate) fn op63(id: &[u8; 32]) -> Condition {
    (63u16, vec![id.to_vec()])
}

/// Convenience: a CREATE_COIN (opcode 51) condition.
pub(crate) fn create_coin(puzzle_hash: &[u8; 32], amount: u64) -> Condition {
    let amount_atom: Vec<u8> = {
        let be = amount.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(be.len());
        let mut v = be[first..].to_vec();
        // CLVM integers are signed: keep the value positive.
        if v.first().is_some_and(|b| b & 0x80 != 0) {
            v.insert(0, 0);
        }
        v
    };
    (51u16, vec![puzzle_hash.to_vec(), amount_atom])
}

/// The coin ID a standard spend of `pk` with this parent and amount has.
/// Coin IDs do not depend on the conditions, so tests learn them first and
/// then build the spends that assert them.
pub(crate) fn standard_coin_id(parent: Bytes32, pk: PublicKey, amount: u64) -> Bytes32 {
    make_standard_spend(parent, pk, amount, &[]).coin.coin_id()
}

/// Run a coin spend's puzzle with its solution, as consensus does, and return
/// the allocator and the condition list. Panics, naming the coin, if the
/// spend does not run.
pub(crate) fn run_spend(coin_spend: &CoinSpend) -> (Allocator, NodePtr) {
    let mut a = Allocator::new();
    let puzzle = node_from_bytes(&mut a, coin_spend.puzzle_reveal.as_ref()).expect("puzzle");
    let solution = node_from_bytes(&mut a, coin_spend.solution.as_ref()).expect("solution");
    let dialect = clvmr::chia_dialect::ChiaDialect::new(clvmr::chia_dialect::ClvmFlags::empty());
    match clvmr::run_program::run_program(&mut a, &dialect, puzzle, solution, u64::MAX) {
        Ok(reduction) => (a, reduction.1),
        Err(e) => panic!(
            "coin spend {} does not run: {e:?}",
            hex::encode(coin_spend.coin.coin_id())
        ),
    }
}

/// The parent and the coin of a CAT whose lineage is a CAT with the same
/// puzzle hash and amount: (parent coin, coin).
fn cat_coins(parent_parent: Bytes32, cat_puzzle_hash: Bytes32, amount: u64) -> (Coin, Coin) {
    let parent = Coin {
        parent_coin_info: parent_parent,
        puzzle_hash: cat_puzzle_hash,
        amount,
    };
    let coin = Coin {
        parent_coin_info: parent.coin_id(),
        puzzle_hash: cat_puzzle_hash,
        amount,
    };
    (parent, coin)
}

/// The full CAT solution of a one-coin ring around `inner_solution`.
fn cat_solution(
    a: &mut Allocator,
    coin: Coin,
    parent_parent: Bytes32,
    parent_inner_puzzle_hash: Bytes32,
    inner_solution: NodePtr,
) -> NodePtr {
    CatSolution {
        inner_puzzle_solution: inner_solution,
        lineage_proof: Some(LineageProof {
            parent_parent_coin_info: parent_parent,
            parent_inner_puzzle_hash,
            parent_amount: coin.amount,
        }),
        prev_coin_id: coin.coin_id(),
        this_coin_info: coin,
        next_coin_proof: CoinProof {
            parent_coin_info: coin.parent_coin_info,
            inner_puzzle_hash: parent_inner_puzzle_hash,
            amount: coin.amount,
        },
        prev_subtotal: 0,
        extra_delta: 0,
    }
    .to_clvm(a)
    .expect("CAT solution")
}

/// `cat_v2` curried with (CAT_MOD_HASH, asset_id, inner).
pub(crate) fn cat_puzzle(a: &mut Allocator, asset_id: [u8; 32], inner: NodePtr) -> NodePtr {
    let cat_mod = node_from_bytes(a, &CAT_PUZZLE).expect("cat_v2 deserializes");
    CurriedProgram {
        program: cat_mod,
        args: CatArgs::new(asset_id.into(), inner),
    }
    .to_clvm(a)
    .expect("curry cat_v2")
}

/// Serialize a spend of `coin` with these puzzle and solution nodes.
fn coin_spend(a: &Allocator, coin: Coin, puzzle: NodePtr, solution: NodePtr) -> CoinSpend {
    CoinSpend::new(
        coin,
        Program::from(node_to_bytes(a, puzzle).expect("serialize puzzle")),
        Program::from(node_to_bytes(a, solution).expect("serialize solution")),
    )
}

/// A running spend of a CAT coin of `asset_id` held in the standard puzzle of
/// `synthetic_key`, whose inner puzzle emits `conditions`.
///
/// The coin's parent is a CAT coin of the same puzzle hash and amount (the
/// lineage proof), and the coin is a one-coin ring, so the amounts created by
/// `conditions` must sum to `amount`. The CAT layer wraps every CREATE_COIN
/// puzzle hash p as wrap((asset_id, none), p). Panics if the spend does not
/// run.
pub(crate) fn make_cat_spend(
    parent_parent: Bytes32,
    asset_id: [u8; 32],
    synthetic_key: PublicKey,
    amount: u64,
    conditions: &[Condition],
) -> CoinSpend {
    let mut a = Allocator::new();
    let (inner, inner_solution) = standard_puzzle_and_solution(&mut a, synthetic_key, conditions);
    let inner_ph: Bytes32 = tree_hash(&a, inner).into();
    let puzzle = cat_puzzle(&mut a, asset_id, inner);
    let cat_ph: Bytes32 = tree_hash(&a, puzzle).into();
    let (_parent, coin) = cat_coins(parent_parent, cat_ph, amount);
    let solution = cat_solution(&mut a, coin, parent_parent, inner_ph, inner_solution);
    let spend = coin_spend(&a, coin, puzzle, solution);
    run_spend(&spend);
    spend
}

/// A running spend of a revocable CAT coin (CHIP-0038) of `asset_id` with
/// hidden puzzle hash `hidden_ph`, whose revocation layer commits to the
/// standard puzzle of `committed_key`.
///
/// The CAT layer's inner solution is `(hidden_flag revealed solution)`, with
/// `revealed` the standard puzzle of `revealed_key` and `solution` the
/// standard solution emitting `conditions`. The holder's path is
/// `hidden_flag` = the empty atom and `revealed_key == committed_key`; only
/// that spend runs (the revocation layer, then the CAT layer, wrap every
/// created puzzle hash p as wrap((asset_id, hidden_ph), p)), and only it is
/// asserted to run. Every other combination (the issuer's path, a one-byte
/// zero flag, a revealed puzzle of another key) is built in the same shape
/// without running it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn make_revocable_cat_spend(
    parent_parent: Bytes32,
    asset_id: [u8; 32],
    hidden_ph: [u8; 32],
    committed_key: PublicKey,
    revealed_key: PublicKey,
    amount: u64,
    hidden_flag: &[u8],
    conditions: &[Condition],
) -> CoinSpend {
    let mut a = Allocator::new();
    let committed_ph = standard_puzzle_hash(committed_key);
    let revocation_mod = node_from_bytes(&mut a, &REVOCATION_LAYER).expect("revocation layer");
    let inner = CurriedProgram {
        program: revocation_mod,
        args: clvm_curried_args!(
            Bytes32::from(REVOCATION_MOD_HASH),
            Bytes32::from(hidden_ph),
            committed_ph
        ),
    }
    .to_clvm(&mut a)
    .expect("curry revocation layer");
    let inner_ph: Bytes32 = tree_hash(&a, inner).into();
    let puzzle = cat_puzzle(&mut a, asset_id, inner);
    let cat_ph: Bytes32 = tree_hash(&a, puzzle).into();
    let (_parent, coin) = cat_coins(parent_parent, cat_ph, amount);

    let (revealed, standard_solution) =
        standard_puzzle_and_solution(&mut a, revealed_key, conditions);
    let flag = a.new_atom(hidden_flag).expect("hidden flag");
    let nil = a.nil();
    let tail = a.new_pair(standard_solution, nil).expect("solution tail");
    let tail = a.new_pair(revealed, tail).expect("revealed");
    let inner_solution = a.new_pair(flag, tail).expect("inner solution");

    let solution = cat_solution(&mut a, coin, parent_parent, inner_ph, inner_solution);
    let spend = coin_spend(&a, coin, puzzle, solution);
    if hidden_flag.is_empty() && committed_key == revealed_key {
        run_spend(&spend);
    }
    spend
}

/// A spend of a `cat_v2` coin of `asset_id` around any inner puzzle, with
/// `inner_solution` (serialized CLVM) as the CAT layer's inner solution.
///
/// For shapes that need not run (a CAT inside a CAT, a CAT around the
/// settlement puzzle): this builder does NOT assert that the spend runs.
pub(crate) fn make_cat_spend_with_inner(
    parent_parent: Bytes32,
    asset_id: [u8; 32],
    inner_puzzle: impl ToClvm<Allocator>,
    inner_solution: &[u8],
    amount: u64,
) -> CoinSpend {
    let mut a = Allocator::new();
    let inner = inner_puzzle.to_clvm(&mut a).expect("inner puzzle");
    let inner_ph: Bytes32 = tree_hash(&a, inner).into();
    let inner_solution = node_from_bytes(&mut a, inner_solution).expect("inner solution");
    let puzzle = cat_puzzle(&mut a, asset_id, inner);
    let cat_ph: Bytes32 = tree_hash(&a, puzzle).into();
    let (_parent, coin) = cat_coins(parent_parent, cat_ph, amount);
    let solution = cat_solution(&mut a, coin, parent_parent, inner_ph, inner_solution);
    coin_spend(&a, coin, puzzle, solution)
}

/// The settlement puzzle's solution: the CLVM list of the serialized
/// notarized payments, each `(nonce . payments)`, serialized.
fn notarized_payments_list(notarized_payments: &[Vec<u8>]) -> Vec<u8> {
    let mut a = Allocator::new();
    let mut list = a.nil();
    for np in notarized_payments.iter().rev() {
        let node = node_from_bytes(&mut a, np).expect("notarized payment deserializes");
        list = a.new_pair(node, list).expect("list pair");
    }
    node_to_bytes(&a, list).expect("serialize notarized payments")
}

/// A running spend of a bare settlement coin (puzzle `SETTLEMENT_PAYMENT`,
/// puzzle hash `SETTLEMENT_PAYMENTS_HASH`) of `amount`, whose solution is the
/// list of `notarized_payments`. Panics if the spend does not run.
pub(crate) fn make_settlement_spend(
    parent: Bytes32,
    notarized_payments: &[Vec<u8>],
    amount: u64,
) -> CoinSpend {
    let coin = Coin {
        parent_coin_info: parent,
        puzzle_hash: SETTLEMENT_PAYMENTS_HASH.into(),
        amount,
    };
    let spend = CoinSpend::new(
        coin,
        Program::from(SETTLEMENT_PAYMENT.to_vec()),
        Program::from(notarized_payments_list(notarized_payments)),
    );
    run_spend(&spend);
    spend
}

/// A running spend of a CAT settlement coin: `cat_v2` of `asset_id` around
/// `SETTLEMENT_PAYMENT`, the list of `notarized_payments` as the CAT layer's
/// inner solution, and a lineage proof whose parent inner puzzle hash is
/// `SETTLEMENT_PAYMENTS_HASH`. The created amounts must sum to `amount` (a
/// one-coin ring). Panics if the spend does not run.
pub(crate) fn make_cat_settlement_spend(
    parent_parent: Bytes32,
    asset_id: [u8; 32],
    notarized_payments: &[Vec<u8>],
    amount: u64,
) -> CoinSpend {
    let spend = make_cat_spend_with_inner(
        parent_parent,
        asset_id,
        Program::from(SETTLEMENT_PAYMENT.to_vec()),
        &notarized_payments_list(notarized_payments),
        amount,
    );
    run_spend(&spend);
    spend
}

/// The standard puzzle of `synthetic_key`, serialized.
pub(crate) fn standard_puzzle_program(synthetic_key: PublicKey) -> Program {
    let mut a = Allocator::new();
    let (puzzle, _) = standard_puzzle_and_solution(&mut a, synthetic_key, &[]);
    Program::from(node_to_bytes(&a, puzzle).expect("serialize"))
}

/// `cat_v2` of `asset_id` around `inner`, serialized.
pub(crate) fn cat_puzzle_program(asset_id: [u8; 32], inner: &Program) -> Program {
    let mut a = Allocator::new();
    let inner = inner.to_clvm(&mut a).expect("inner");
    let puzzle = cat_puzzle(&mut a, asset_id, inner);
    Program::from(node_to_bytes(&a, puzzle).expect("serialize"))
}

/// A coin spend of these puzzle and solution nodes: a coin of `amount` whose
/// puzzle hash is the puzzle's tree hash. Nothing is run.
pub(crate) fn spend_from_nodes(
    a: &Allocator,
    parent: Bytes32,
    amount: u64,
    puzzle: NodePtr,
    solution: NodePtr,
) -> CoinSpend {
    let coin = Coin {
        parent_coin_info: parent,
        puzzle_hash: tree_hash(a, puzzle).into(),
        amount,
    };
    coin_spend(a, coin, puzzle, solution)
}

/// The coin ID of [`make_cat_spend`] with these arguments (it does not depend
/// on the conditions).
pub(crate) fn cat_coin_id(
    parent_parent: Bytes32,
    asset_id: [u8; 32],
    synthetic_key: PublicKey,
    amount: u64,
) -> Bytes32 {
    let cat_ph: Bytes32 = Wrapper::cat(asset_id)
        .wrap(&standard_puzzle_hash(synthetic_key).to_bytes())
        .into();
    cat_coins(parent_parent, cat_ph, amount).1.coin_id()
}

// --- The vectors file ---

/// The CHIP-0057 vectors file, parsed. Panics if it is missing or malformed.
pub(crate) fn chip_vectors() -> serde_json::Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../tests/data/chip-0057-test_vectors.json"
    );
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("cannot read the vectors file {path}: {e}"));
    serde_json::from_str(&text).expect("the vectors file is valid JSON")
}

/// The vector called `name`, from "payments" or "settlement_payments".
/// Panics on an unknown name.
pub(crate) fn vector(name: &str) -> serde_json::Value {
    let all = chip_vectors();
    for list in ["payments", "settlement_payments"] {
        if let Some(found) = all[list]
            .as_array()
            .and_then(|v| v.iter().find(|p| p["name"] == name))
        {
            return found.clone();
        }
    }
    panic!("no vector named {name}");
}

/// A 32-byte value from a hex string.
pub(crate) fn hex32(v: &serde_json::Value) -> [u8; 32] {
    let s = v.as_str().unwrap_or_else(|| panic!("expected a hex string, got {v}"));
    hex::decode(s)
        .expect("hex")
        .try_into()
        .unwrap_or_else(|_| panic!("expected 32 bytes: {s}"))
}

/// A G1 public key from a hex string.
pub(crate) fn pk_hex(v: &serde_json::Value) -> PublicKey {
    let s = v.as_str().unwrap_or_else(|| panic!("expected a hex string, got {v}"));
    let bytes: [u8; 48] = hex::decode(s).expect("hex").try_into().expect("48 bytes");
    PublicKey::from_bytes(&bytes).expect("valid G1 point")
}

/// A secret key from a hex string.
pub(crate) fn sk_hex(v: &serde_json::Value) -> SecretKey {
    SecretKey::from_bytes(&hex32(v)).expect("valid secret key")
}

/// A wrapper from its JSON form `{asset_id, hidden_puzzle_hash | null}`.
pub(crate) fn wrapper_json(v: &serde_json::Value) -> Wrapper {
    Wrapper {
        asset_id: hex32(&v["asset_id"]),
        hidden_puzzle_hash: if v["hidden_puzzle_hash"].is_null() {
            None
        } else {
            Some(hex32(&v["hidden_puzzle_hash"]))
        },
    }
}
