//! Read-only census of mainnet spends for the CHIP-0057 work on CATs and offers.
//!
//! `kinds`     — count spends by puzzle kind (standard XCH, CAT over the
//!               standard puzzle, CAT over the revocation layer, other CAT,
//!               other) and the ASSERT_CONCURRENT_SPEND cycles by the kinds
//!               of spend they contain.
//! `wrap-cost` — compare matching CAT-wrapped puzzle hashes against the
//!               assets of the paying group with matching against every asset
//!               in the block: wrap hashes, response bytes, filter tests.
//! `offers`    — count settlement-coin spends and who asserts their
//!               announcements, and evaluate cut-through variants in which a
//!               group's outputs include the children of the spends it asserts.
//!
//! Every subcommand walks heights [start, end) and looks only at blocks that
//! carry a transactions generator.
//!
//! The database is opened through `ChiaBlockReader::open` (read-only, one
//! connection). Nothing is written to it. No network or RPC calls are made.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use chia_consensus::flags::ConsensusFlags;
use chia_consensus::opcodes::{
    parse_opcode, ConditionOpcode, ASSERT_COIN_ANNOUNCEMENT, ASSERT_CONCURRENT_SPEND,
    ASSERT_PUZZLE_ANNOUNCEMENT, CREATE_COIN, CREATE_COIN_ANNOUNCEMENT, CREATE_PUZZLE_ANNOUNCEMENT,
};
use chia_consensus::validation_error::{first, next, rest};
use chia_protocol::{CoinSpend, FullBlock};
use chia_puzzles::{
    CAT_PUZZLE_HASH, P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE_HASH, REVOCATION_LAYER_HASH,
    SETTLEMENT_PAYMENT_HASH,
};
use clap::{Args, Parser, Subcommand};
use clvm_traits::{destructure_list, destructure_quote, match_list, match_quote, FromClvm, MatchByte};
use clvm_utils::{tree_hash, CurriedProgram};
use clvmr::{Allocator, NodePtr, SExp};
use sha2::{Digest, Sha256};

use sp_service::block_reader::ChiaBlockReader;
use sp_service::generator::extract_coin_spends;

type Error = Box<dyn std::error::Error>;

/// CUT_THROUGH_DEPTH of the light-wallet draft.
const CUT_THROUGH_DEPTH: u32 = 1000;

/// Heights per day at the target block rate.
const HEIGHTS_PER_DAY: f64 = 4608.0;

/// M of the block filter (BIP-158, M = 2^20): one false positive per M tests.
const FILTER_M: f64 = 1_048_576.0;

#[derive(Parser)]
#[command(about = "Read-only mainnet census of spend kinds, CAT wrap cost and offers")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args)]
struct Range {
    #[arg(long)]
    db: PathBuf,
    /// First height (inclusive).
    #[arg(long)]
    start: u32,
    /// Last height (exclusive).
    #[arg(long)]
    end: u32,
}

#[derive(Subcommand)]
enum Cmd {
    /// Spend kinds and concurrent-spend cycles over heights [start, end).
    Kinds(Range),
    /// Cost of matching CAT-wrapped puzzle hashes per group and per block.
    WrapCost(Range),
    /// Settlement-coin spends and cut-through variants for groups that assert them.
    Offers(Range),
}

fn main() -> Result<(), Error> {
    match Cli::parse().cmd {
        Cmd::Kinds(r) => kinds(&r.db, r.start, r.end),
        Cmd::WrapCost(r) => wrap_cost(&r.db, r.start, r.end),
        Cmd::Offers(r) => offers(&r.db, r.start, r.end),
    }
}

/// Open the database and check that the range lies below its peak.
fn open(db: &Path, start: u32, end: u32) -> Result<(ChiaBlockReader, u32), Error> {
    let reader = ChiaBlockReader::open(db)?;
    let peak = reader.get_peak_height()?.ok_or("empty database")?;
    if start >= end {
        return Err(format!("empty range [{start}, {end})").into());
    }
    if end > peak {
        return Err(format!("end {end} is above the peak {peak}").into());
    }
    Ok((reader, peak))
}

// ---------------------------------------------------------------------------
// One spend, reduced to what the census looks at.
// ---------------------------------------------------------------------------

/// The CAT layer of a puzzle reveal: the CAT puzzle with three curried
/// arguments (mod hash, asset ID, inner puzzle).
struct CatLayer {
    /// The asset ID, when the second argument is an atom.
    asset_id: Option<Vec<u8>>,
    /// Tree hash of the inner puzzle.
    inner_hash: [u8; 32],
    /// Tree hash of the inner puzzle's module (the inner puzzle uncurried).
    inner_module_hash: [u8; 32],
}

/// A condition as the puzzle output it: the opcode and the atom arguments
/// that follow it, up to the first argument that is not an atom (a
/// CREATE_COIN memo list, for example).
struct Cond {
    opcode: ConditionOpcode,
    args: Vec<Vec<u8>>,
}

impl Cond {
    /// The first argument, when it is 32 bytes long.
    fn arg32(&self) -> Option<[u8; 32]> {
        self.args.first()?.as_slice().try_into().ok()
    }
}

struct Spend {
    coin_id: [u8; 32],
    puzzle_hash: [u8; 32],
    /// Tree hash of the puzzle reveal's module (the reveal uncurried).
    module_hash: [u8; 32],
    /// Set when the module is the CAT puzzle with three curried arguments.
    cat: Option<CatLayer>,
    /// The conditions with one of the six opcodes the census uses.
    conditions: Vec<Cond>,
}

impl Spend {
    fn is_standard(&self) -> bool {
        self.module_hash == P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE_HASH
    }

    fn is_cat_over_standard(&self) -> bool {
        self.cat
            .as_ref()
            .is_some_and(|c| c.inner_module_hash == P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE_HASH)
    }

    /// Coin IDs named by this spend's ASSERT_CONCURRENT_SPEND conditions.
    fn concurrent_assertions(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.conditions
            .iter()
            .filter(|c| c.opcode == ASSERT_CONCURRENT_SPEND)
            .filter_map(Cond::arg32)
    }
}

/// Split `(a (q . module) args)` into the module and its curried arguments,
/// where `args` is `(c (q . arg) args)` repeated and ends with the atom 1.
/// A program that is not of that form is its own module, with no arguments.
fn uncurry(a: &Allocator, program: NodePtr) -> (NodePtr, Vec<NodePtr>) {
    let Ok(curried) = CurriedProgram::<NodePtr, NodePtr>::from_clvm(a, program) else {
        return (program, Vec::new());
    };
    let mut args = Vec::new();
    let mut tail = curried.args;
    while let Ok(destructure_list!(_, destructure_quote!(arg), more)) =
        <match_list!(MatchByte<4>, match_quote!(NodePtr), NodePtr)>::from_clvm(a, tail)
    {
        args.push(arg);
        tail = more;
    }
    if MatchByte::<1>::from_clvm(a, tail).is_err() {
        return (program, Vec::new());
    }
    (curried.program, args)
}

/// Walk a puzzle's output the way consensus walks a condition list and keep
/// the conditions the census uses.
fn parse_conditions(a: &Allocator, conditions_node: NodePtr) -> Vec<Cond> {
    let flags = ConsensusFlags::empty();
    let mut conditions = Vec::new();
    let mut iter = conditions_node;
    while let Ok(Some((condition, tail))) = next(a, iter) {
        iter = tail;
        let Ok(op_node) = first(a, condition) else { continue };
        let Some(opcode) = parse_opcode(a, op_node, flags) else { continue };
        if !matches!(
            opcode,
            CREATE_COIN
                | CREATE_COIN_ANNOUNCEMENT
                | ASSERT_COIN_ANNOUNCEMENT
                | CREATE_PUZZLE_ANNOUNCEMENT
                | ASSERT_PUZZLE_ANNOUNCEMENT
                | ASSERT_CONCURRENT_SPEND
        ) {
            continue;
        }
        let mut args = Vec::new();
        let mut arg_iter = rest(a, condition).unwrap_or(condition);
        while let SExp::Pair(arg, more) = a.sexp(arg_iter) {
            let SExp::Atom = a.sexp(arg) else { break };
            args.push(a.atom(arg).as_ref().to_vec());
            arg_iter = more;
        }
        conditions.push(Cond { opcode, args });
    }
    conditions
}

/// Classify a spend's puzzle reveal and run it with its solution (same
/// dialect and cost limit as grouping.rs).
fn examine_spend(spend: &CoinSpend) -> Result<Spend, Error> {
    let mut a = Allocator::new();
    let puzzle = clvmr::serde::node_from_bytes(&mut a, spend.puzzle_reveal.as_ref())?;
    let solution = clvmr::serde::node_from_bytes(&mut a, spend.solution.as_ref())?;

    let (module, args) = uncurry(&a, puzzle);
    let module_hash: [u8; 32] = tree_hash(&a, module).into();
    let cat = if module_hash == CAT_PUZZLE_HASH && args.len() == 3 {
        let asset_id = match a.sexp(args[1]) {
            SExp::Atom => Some(a.atom(args[1]).as_ref().to_vec()),
            SExp::Pair(..) => None,
        };
        let (inner_module, _) = uncurry(&a, args[2]);
        Some(CatLayer {
            asset_id,
            inner_hash: tree_hash(&a, args[2]).into(),
            inner_module_hash: tree_hash(&a, inner_module).into(),
        })
    } else {
        None
    };

    let dialect = clvmr::chia_dialect::ChiaDialect::new(clvmr::chia_dialect::ClvmFlags::empty());
    let output = clvmr::run_program::run_program(&mut a, &dialect, puzzle, solution, u64::MAX)?;
    Ok(Spend {
        coin_id: spend.coin.coin_id().into(),
        puzzle_hash: spend.coin.puzzle_hash.into(),
        module_hash,
        cat,
        conditions: parse_conditions(&a, output.1),
    })
}

/// Every spend of a block, examined. Fails when the generator or one of the
/// puzzles fails to run.
fn block_spends(reader: &ChiaBlockReader, block: &FullBlock) -> Result<Vec<Spend>, Error> {
    extract_coin_spends(reader, block)?.iter().map(examine_spend).collect()
}

/// The strongly connected components with two or more vertices of a directed
/// graph, each sorted, in order of their smallest vertex. Works from the set
/// of vertices reachable from each vertex that has an edge, which is enough
/// for the graphs of one block.
fn cycles(adj: &HashMap<usize, Vec<usize>>) -> Vec<Vec<usize>> {
    let reach = |from: usize| -> HashSet<usize> {
        let mut seen = HashSet::new();
        let mut stack = vec![from];
        while let Some(v) = stack.pop() {
            for &w in adj.get(&v).map_or(&[][..], Vec::as_slice) {
                if seen.insert(w) {
                    stack.push(w);
                }
            }
        }
        seen
    };
    let reachable: HashMap<usize, HashSet<usize>> = adj.keys().map(|&v| (v, reach(v))).collect();
    let mut vertices: Vec<usize> = adj.keys().copied().collect();
    vertices.sort_unstable();
    let mut done: HashSet<usize> = HashSet::new();
    let mut components = Vec::new();
    for v in vertices {
        if done.contains(&v) || !reachable[&v].contains(&v) {
            continue;
        }
        let mut component: Vec<usize> = reachable[&v]
            .iter()
            .copied()
            .filter(|w| reachable.get(w).is_some_and(|r| r.contains(&v)))
            .collect();
        component.sort_unstable();
        done.extend(component.iter().copied());
        if component.len() >= 2 {
            components.push(component);
        }
    }
    components
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// kinds
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
enum Kind {
    XchStd,
    CatStd,
    CatRev,
    CatOther,
    Other,
}

fn kind_of_spend(spend: &Spend) -> Kind {
    if spend.is_standard() {
        Kind::XchStd
    } else if spend.module_hash == CAT_PUZZLE_HASH {
        match &spend.cat {
            Some(c) if c.inner_module_hash == P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE_HASH => {
                Kind::CatStd
            }
            Some(c) if c.inner_module_hash == REVOCATION_LAYER_HASH => Kind::CatRev,
            _ => Kind::CatOther,
        }
    } else {
        Kind::Other
    }
}

fn kinds(db: &Path, start: u32, end: u32) -> Result<(), Error> {
    let (reader, _) = open(db, start, end)?;
    let mut kinds: BTreeMap<Kind, usize> = BTreeMap::new();
    let mut assets: HashSet<Vec<u8>> = HashSet::new();
    let mut cycles_by_content: BTreeMap<String, usize> = BTreeMap::new();
    let (mut tx_blocks, mut v0_differs, mut errs) = (0usize, 0usize, 0usize);
    let (mut std_in_mixed, mut blocks_with_cat_std) = (0usize, 0usize);
    // Multi-input groups when XCH and CAT standard spends are eligible: with a
    // graph of eligible spends only, and with a graph of all spends in which
    // a coin that is not eligible binds without contributing a key.
    let (mut multi_eligible_graph, mut multi_all_graph) = (0usize, 0usize);
    let (mut joined_through_others, mut largest_joined) = (0usize, 0usize);

    for height in start..end {
        let Some((_, block)) = reader.read_block(height)? else { continue };
        if block.transactions_generator.is_none() {
            continue;
        }
        tx_blocks += 1;
        let spends = match block_spends(&reader, &block) {
            Ok(s) => s,
            Err(e) => {
                errs += 1;
                eprintln!("height {height}: {e}");
                continue;
            }
        };
        let ids: HashMap<[u8; 32], usize> =
            spends.iter().enumerate().map(|(i, s)| (s.coin_id, i)).collect();
        let kind_of: Vec<Kind> = spends.iter().map(kind_of_spend).collect();
        for (spend, kind) in spends.iter().zip(&kind_of) {
            *kinds.entry(*kind).or_default() += 1;
            if let Some(asset_id) = spend.cat.as_ref().and_then(|c| c.asset_id.as_ref()) {
                assets.insert(asset_id.clone());
            }
        }
        if kind_of.contains(&Kind::CatStd) {
            blocks_with_cat_std += 1;
        }

        // The concurrent-spend graph over all spends, and over the standard
        // XCH spends alone (the graph a version 0 scanner builds).
        let mut adj: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut adj_std: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut adj_eligible: HashMap<usize, Vec<usize>> = HashMap::new();
        let eligible = |k: Kind| matches!(k, Kind::XchStd | Kind::CatStd | Kind::CatRev);
        for (i, spend) in spends.iter().enumerate() {
            for id in spend.concurrent_assertions() {
                if let Some(&j) = ids.get(&id) {
                    adj.entry(i).or_default().push(j);
                    if kind_of[i] == Kind::XchStd && kind_of[j] == Kind::XchStd {
                        adj_std.entry(i).or_default().push(j);
                    }
                    if eligible(kind_of[i]) && eligible(kind_of[j]) {
                        adj_eligible.entry(i).or_default().push(j);
                    }
                }
            }
        }
        let std_cycles: HashSet<Vec<usize>> = cycles(&adj_std).into_iter().collect();
        let eligible_cycles: HashSet<Vec<usize>> = cycles(&adj_eligible).into_iter().collect();
        multi_eligible_graph += eligible_cycles.len();
        for component in cycles(&adj) {
            let members: Vec<usize> =
                component.iter().copied().filter(|&i| eligible(kind_of[i])).collect();
            if members.len() >= 2 {
                multi_all_graph += 1;
                if !eligible_cycles.contains(&members) {
                    joined_through_others += 1;
                    largest_joined = largest_joined.max(members.len());
                }
            }
            let mut content: BTreeMap<Kind, usize> = BTreeMap::new();
            for &i in &component {
                *content.entry(kind_of[i]).or_default() += 1;
            }
            let label = content.keys().map(|k| format!("{k:?}")).collect::<Vec<_>>().join("+");
            *cycles_by_content.entry(label).or_default() += 1;
            let xch: Vec<usize> =
                component.iter().copied().filter(|&i| kind_of[i] == Kind::XchStd).collect();
            if !xch.is_empty() && xch.len() < component.len() {
                std_in_mixed += xch.len();
                // Would a version 0 scanner form the same group from the XCH coins?
                if xch.len() >= 2 && !std_cycles.contains(&xch) {
                    v0_differs += 1;
                }
            }
        }
    }

    let total: usize = kinds.values().sum();
    println!("heights [{start}, {end})");
    println!("transaction blocks {tx_blocks} (errors {errs}), spends {total}");
    for (k, v) in &kinds {
        println!("  {k:?}: {v} ({:.1}%)", 100.0 * *v as f64 / total as f64);
    }
    println!(
        "blocks with a CAT spend whose inner puzzle is the standard puzzle: {blocks_with_cat_std}"
    );
    println!("distinct CAT asset ids seen: {}", assets.len());
    println!("concurrent-spend cycles (size >= 2) over ALL spends, by what they contain:");
    for (k, v) in &cycles_by_content {
        println!("  {k}: {v}");
    }
    println!("XCH standard coins sitting in a cycle with other kinds: {std_in_mixed}");
    println!(
        "cycles where 2+ XCH coins are bound only through a non-XCH coin (v0 would split them): \
         {v0_differs}"
    );
    println!(
        "multi-input groups with XCH and CAT standard spends eligible: {multi_eligible_graph} \
         over eligible spends only, {multi_all_graph} when other coins bind too"
    );
    println!(
        "  of the latter, groups whose coins are joined only through another coin: \
         {joined_through_others} (largest has {largest_joined} eligible coins)"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// wrap-cost
// ---------------------------------------------------------------------------

fn hash_atom(x: &[u8]) -> [u8; 32] {
    sha256(&[&[1], x])
}

fn hash_pair(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    sha256(&[&[2], l, r])
}

/// Tree hash of the CAT puzzle curried with (mod hash, asset ID, inner
/// puzzle), from the inner puzzle hash. This is the hash a client computes
/// per candidate and asset, and the one `wrap-cost` times.
fn cat_puzzle_hash(cat_mod: &[u8; 32], asset_id: &[u8; 32], inner_ph: &[u8; 32]) -> [u8; 32] {
    let (nil, one, op_a, op_c) = (hash_atom(&[]), hash_atom(&[1]), hash_atom(&[2]), hash_atom(&[4]));
    let quoted = |h: &[u8; 32]| hash_pair(&one, h);
    let mut tree = one;
    for arg in [*inner_ph, hash_atom(asset_id), hash_atom(cat_mod)] {
        tree = hash_pair(&op_c, &hash_pair(&quoted(&arg), &hash_pair(&tree, &nil)));
    }
    hash_pair(&op_a, &hash_pair(&quoted(cat_mod), &hash_pair(&tree, &nil)))
}

fn wrap_cost(db: &Path, start: u32, end: u32) -> Result<(), Error> {
    // Time the wrap hash; the two bytes printed keep the loop from being optimised out.
    let mut x = [7u8; 32];
    let t = Instant::now();
    for _ in 0..1_000_000 {
        x = cat_puzzle_hash(&CAT_PUZZLE_HASH, &[9u8; 32], &x);
    }
    // Seconds for 1e6 runs = microseconds per run.
    let wrap_us = t.elapsed().as_secs_f64();
    println!(
        "CAT wrap hash: {wrap_us:.2} microseconds each (1e6 runs, one core)  [{:02x}{:02x}]",
        x[0], x[1]
    );

    let (reader, _) = open(db, start, end)?;
    let days = f64::from(end - start) / HEIGHTS_PER_DAY;
    let (mut tweaks_v0, mut tweaks_uni, mut by_group, mut by_block) = (0u64, 0u64, 0u64, 0u64);
    let (mut bytes_group, mut bytes_block, mut blocks_with_tweaks) = (0u64, 0u64, 0u64);
    let mut assets_per_block: Vec<usize> = Vec::new();
    let mut checked = false;

    for height in start..end {
        let Some((_, block)) = reader.read_block(height)? else { continue };
        if block.transactions_generator.is_none() {
            continue;
        }
        let spends = block_spends(&reader, &block).map_err(|e| format!("height {height}: {e}"))?;
        let ids: HashMap<[u8; 32], usize> =
            spends.iter().enumerate().map(|(i, s)| (s.coin_id, i)).collect();

        // Per spend: Some(None) = XCH standard, Some(Some(asset)) = CAT over
        // standard, None = other.
        let mut elig: Vec<Option<Option<[u8; 32]>>> = Vec::with_capacity(spends.len());
        let mut block_assets: HashSet<[u8; 32]> = HashSet::new();
        for spend in &spends {
            let mut e = None;
            if spend.is_standard() {
                e = Some(None);
            } else if let Some(cat) = &spend.cat {
                let asset = cat.asset_id.as_deref().and_then(|v| <[u8; 32]>::try_from(v).ok());
                if let Some(asset) = asset {
                    block_assets.insert(asset);
                    if spend.is_cat_over_standard() {
                        e = Some(Some(asset));
                    }
                    if !checked {
                        // The wrap hash must reproduce a real CAT coin's puzzle hash.
                        let got = cat_puzzle_hash(&CAT_PUZZLE_HASH, &asset, &cat.inner_hash);
                        if got != spend.puzzle_hash {
                            return Err(format!("height {height}: wrap hash mismatch").into());
                        }
                        checked = true;
                    }
                }
            }
            elig.push(e);
        }
        let n_xch = elig.iter().filter(|e| **e == Some(None)).count() as u64;
        let n_cat = elig.iter().filter(|e| matches!(e, Some(Some(_)))).count() as u64;

        // Cycles among eligible spends, XCH and CAT together.
        let mut adj: HashMap<usize, Vec<usize>> = HashMap::new();
        for (i, spend) in spends.iter().enumerate() {
            if elig[i].is_none() {
                continue;
            }
            for id in spend.concurrent_assertions() {
                if let Some(&j) = ids.get(&id) {
                    if elig[j].is_some() {
                        adj.entry(i).or_default().push(j);
                    }
                }
            }
        }
        let (mut cyc_all, mut cyc_xch_only, mut cyc_assets) = (0u64, 0u64, 0u64);
        for component in cycles(&adj) {
            cyc_all += 1;
            let assets: HashSet<[u8; 32]> = component.iter().filter_map(|&i| elig[i]?).collect();
            if assets.is_empty() {
                cyc_xch_only += 1;
            }
            cyc_assets += assets.len() as u64;
        }

        let t_v0 = n_xch + cyc_xch_only; // close to today's list
        let t_uni = n_xch + n_cat + cyc_all; // one group across assets
        tweaks_v0 += t_v0;
        tweaks_uni += t_uni;
        let a_blk = block_assets.len() as u64;
        by_group += n_cat + cyc_assets; // wraps to try: only the group's own assets
        by_block += t_uni * a_blk; // wraps to try: every asset in the block
        if t_uni > 0 {
            blocks_with_tweaks += 1;
            assets_per_block.push(a_blk as usize);
            bytes_block += 4 + 32 * a_blk; // one asset list per block entry
            bytes_group += t_uni + 32 * (n_cat + cyc_assets); // a count byte per point plus its assets
        }
    }

    println!(
        "heights [{start}, {end}) = {days:.2} days of chain; all figures below are PER DAY"
    );
    if assets_per_block.is_empty() {
        println!("no blocks with tweak points");
        return Ok(());
    }
    assets_per_block.sort_unstable();
    let n = assets_per_block.len();
    let pct = |p: f64| assets_per_block[((n as f64 - 1.0) * p) as usize];
    println!(
        "tweak points: XCH only {:.0}, with CAT inputs {:.0} (+{:.1}%)",
        tweaks_v0 as f64 / days,
        tweaks_uni as f64 / days,
        100.0 * (tweaks_uni as f64 / tweaks_v0 as f64 - 1.0)
    );
    println!(
        "blocks with tweak points {:.0}; CAT assets per such block: mean {:.2}, median {}, \
         95th pct {}, max {}",
        blocks_with_tweaks as f64 / days,
        assets_per_block.iter().sum::<usize>() as f64 / n as f64,
        pct(0.5),
        pct(0.95),
        assets_per_block[n - 1]
    );
    println!(
        "wrap hashes per candidate: group's own assets {:.0}, every asset in the block {:.0}",
        by_group as f64 / days,
        by_block as f64 / days
    );
    println!(
        "  CPU for those, per candidate: {:.4} s vs {:.4} s",
        by_group as f64 / days * wrap_us * 1e-6,
        by_block as f64 / days * wrap_us * 1e-6
    );
    println!(
        "extra response bytes: per-group asset lists {:.0}, per-block asset list {:.0}",
        bytes_group as f64 / days,
        bytes_block as f64 / days
    );
    println!(
        "extra filter tests per candidate {:.0} -> expected false positives {:.4} per day",
        by_block as f64 / days,
        by_block as f64 / days / FILTER_M
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// offers
// ---------------------------------------------------------------------------

fn offers(db: &Path, start: u32, end: u32) -> Result<(), Error> {
    let (reader, peak) = open(db, start, end)?;

    let (mut settle_spends, mut settle_by_elig, mut settle_by_other, mut settle_by_none) =
        (0u64, 0u64, 0u64, 0u64);
    let (mut settle_payments, mut pay_by_elig) = (0u64, 0u64);
    let (mut groups, mut g_assoc, mut g_assoc_settle) = (0u64, 0u64, 0u64);
    let (mut exh_children, mut exh_ext, mut exh_closure) = (0u64, 0u64, 0u64);
    let (mut gs_exh_children, mut gs_exh_ext) = (0u64, 0u64);
    let (mut v_settle, mut v_puz, mut v_nonelig) = (0u64, 0u64, 0u64);
    let mut missing = 0u64;

    for height in start..end {
        let Some((_, block)) = reader.read_block(height)? else { continue };
        if block.transactions_generator.is_none() {
            continue;
        }
        let spends = block_spends(&reader, &block).map_err(|e| format!("height {height}: {e}"))?;
        let n = spends.len();
        let idx: HashMap<[u8; 32], usize> =
            spends.iter().enumerate().map(|(i, s)| (s.coin_id, i)).collect();

        // A settlement coin is the settlement puzzle bare or under a CAT layer;
        // an eligible coin is the standard puzzle bare or under a CAT layer.
        let settle: Vec<bool> = spends
            .iter()
            .map(|s| {
                s.puzzle_hash == SETTLEMENT_PAYMENT_HASH
                    || s.cat.as_ref().is_some_and(|c| c.inner_hash == SETTLEMENT_PAYMENT_HASH)
            })
            .collect();
        let elig: Vec<bool> = spends
            .iter()
            .zip(&settle)
            .map(|(s, &settle)| !settle && (s.is_standard() || s.is_cat_over_standard()))
            .collect();

        // Children and announcements made.
        let mut children: Vec<Vec<[u8; 32]>> = vec![Vec::new(); n];
        let mut made: HashMap<[u8; 32], usize> = HashMap::new();
        for (i, spend) in spends.iter().enumerate() {
            for c in &spend.conditions {
                match c.opcode {
                    CREATE_COIN if c.args.len() >= 2 && c.args[0].len() == 32 => {
                        children[i].push(sha256(&[&spend.coin_id, &c.args[0], &c.args[1]]));
                    }
                    CREATE_COIN_ANNOUNCEMENT if !c.args.is_empty() => {
                        made.insert(sha256(&[&spend.coin_id, &c.args[0]]), i);
                    }
                    CREATE_PUZZLE_ANNOUNCEMENT if !c.args.is_empty() => {
                        made.insert(sha256(&[&spend.puzzle_hash, &c.args[0]]), i);
                    }
                    _ => {}
                }
            }
        }
        // Announcement assertions, and concurrent-spend edges among eligible spends.
        let mut asserts: Vec<Vec<usize>> = vec![Vec::new(); n]; // spends whose announcement i asserts
        let mut asserts_puz: Vec<Vec<usize>> = vec![Vec::new(); n]; // same, puzzle announcements only
        let mut asserted_by: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut adj: HashMap<usize, Vec<usize>> = HashMap::new();
        for (i, spend) in spends.iter().enumerate() {
            for c in &spend.conditions {
                let Some(arg) = c.arg32() else { continue };
                match c.opcode {
                    ASSERT_COIN_ANNOUNCEMENT | ASSERT_PUZZLE_ANNOUNCEMENT => {
                        if let Some(&j) = made.get(&arg) {
                            if j != i {
                                asserts[i].push(j);
                                asserted_by[j].push(i);
                                if c.opcode == ASSERT_PUZZLE_ANNOUNCEMENT {
                                    asserts_puz[i].push(j);
                                }
                            }
                        }
                    }
                    ASSERT_CONCURRENT_SPEND if elig[i] => {
                        if let Some(&j) = idx.get(&arg) {
                            if elig[j] {
                                adj.entry(i).or_default().push(j);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        for i in (0..n).filter(|&i| settle[i]) {
            settle_spends += 1;
            settle_payments += children[i].len() as u64;
            if asserted_by[i].iter().any(|&j| elig[j]) {
                settle_by_elig += 1;
                pay_by_elig += children[i].len() as u64;
            } else if !asserted_by[i].is_empty() {
                settle_by_other += 1;
            } else {
                settle_by_none += 1;
            }
        }

        // Spent state of every coin created in the block. A set of coins is
        // gone when each was spent at least CUT_THROUGH_DEPTH below the peak.
        let all: Vec<[u8; 32]> = children.iter().flatten().copied().collect();
        let spent = reader.check_coins_spent(&all)?;
        missing += all.iter().filter(|c| !spent.contains_key(*c)).count() as u64;
        let gone = |set: &HashSet<[u8; 32]>| -> bool {
            set.iter()
                .all(|c| matches!(spent.get(c), Some(Some(h)) if h + CUT_THROUGH_DEPTH <= peak))
        };

        // Groups: every eligible spend alone, plus cycles of eligible spends.
        let mut group_list: Vec<Vec<usize>> =
            (0..n).filter(|&i| elig[i]).map(|i| vec![i]).collect();
        group_list.extend(cycles(&adj));
        for g in &group_list {
            groups += 1;
            let members: HashSet<usize> = g.iter().copied().collect();
            let own: HashSet<[u8; 32]> =
                g.iter().flat_map(|&i| children[i].iter().copied()).collect();
            let assoc: HashSet<usize> = g
                .iter()
                .flat_map(|&i| asserts[i].iter().copied())
                .filter(|j| !members.contains(j))
                .collect();
            let mut ext = own.clone();
            for &j in &assoc {
                ext.extend(children[j].iter().copied());
            }
            // Closure: keep following assertions out of the associated spends.
            let mut closure_spends: HashSet<usize> = assoc.clone();
            let mut stack: Vec<usize> = assoc.iter().copied().collect();
            while let Some(x) = stack.pop() {
                for &m in &asserts[x] {
                    if !members.contains(&m) && closure_spends.insert(m) {
                        stack.push(m);
                    }
                }
            }
            let mut closure = own.clone();
            for &j in &closure_spends {
                closure.extend(children[j].iter().copied());
            }
            let (e1, e2, e3) = (gone(&own), gone(&ext), gone(&closure));

            // Variants: own children plus the children of some of the asserted spends.
            let variant = |pick: &dyn Fn(usize, usize) -> bool| -> bool {
                let mut set = own.clone();
                for &i in g {
                    for &j in &asserts[i] {
                        if !members.contains(&j) && pick(i, j) {
                            set.extend(children[j].iter().copied());
                        }
                    }
                }
                gone(&set)
            };
            v_settle += u64::from(variant(&|i, j| settle[j] && asserts_puz[i].contains(&j)));
            v_puz += u64::from(variant(&|i, j| asserts_puz[i].contains(&j)));
            v_nonelig += u64::from(variant(&|_, j| !elig[j]));

            exh_children += u64::from(e1);
            exh_ext += u64::from(e2);
            exh_closure += u64::from(e3);
            if !assoc.is_empty() {
                g_assoc += 1;
            }
            if assoc.iter().any(|&j| settle[j]) {
                g_assoc_settle += 1;
                gs_exh_children += u64::from(e1);
                gs_exh_ext += u64::from(e2);
            }
        }
    }

    let p = |x: u64, y: u64| if y == 0 { 0.0 } else { 100.0 * x as f64 / y as f64 };
    println!("heights [{start}, {end}) (database peak {peak})");
    println!("settlement-coin spends {settle_spends}, creating {settle_payments} coins");
    println!(
        "  asserted by an eligible coin {settle_by_elig} ({:.1}%), only by other coins \
         {settle_by_other}, by nobody {settle_by_none}",
        p(settle_by_elig, settle_spends)
    );
    println!(
        "  coins created by settlement spends that an eligible coin asserts: {pay_by_elig} ({:.1}%)",
        p(pay_by_elig, settle_payments)
    );
    println!(
        "groups {groups}; asserting another spend's announcement {g_assoc} ({:.1}%); asserting a \
         settlement spend {g_assoc_settle} ({:.2}%)",
        p(g_assoc, groups),
        p(g_assoc_settle, groups)
    );
    println!(
        "groups a server may omit: children only {:.2}%, plus asserted spends' children {:.2}%, \
         plus full closure {:.2}%",
        p(exh_children, groups),
        p(exh_ext, groups),
        p(exh_closure, groups)
    );
    println!(
        "  variants: only settlement spends {:.2}%, only puzzle announcements {:.2}%, only \
         non-eligible spends {:.2}%",
        p(v_settle, groups),
        p(v_puz, groups),
        p(v_nonelig, groups)
    );
    println!(
        "  among groups asserting a settlement spend: children only {:.1}%, with the extension {:.1}%",
        p(gs_exh_children, g_assoc_settle),
        p(gs_exh_ext, g_assoc_settle)
    );
    println!("coin lookups not found in the database: {missing}");
    Ok(())
}
