//! Wrappers of CAT coins (CHIP-0057 "Extension to CATs", "Wrappers").
//!
//! A wrapper W = (asset_id, hidden_ph) names the layers around the standard
//! puzzle of a CAT coin: the `cat_v2` layer with its asset ID and, for a
//! revocable CAT (CHIP-0038), the revocation layer with its hidden puzzle
//! hash. An XCH coin has no wrapper (`None`).
//!
//! `wrap(W, h)` is computed from tree hashes alone, as the CHIP defines it,
//! so a scanner can test a candidate one-time puzzle hash under every wrapper
//! of a block without building any puzzle.

use clvm_utils::{curry_tree_hash, tree_hash_atom, TreeHash};

/// Tree hash of `cat_v2` (the CHIP's `CAT_MOD_HASH`).
pub const CAT_MOD_HASH: [u8; 32] = chia_puzzles::CAT_PUZZLE_HASH;

/// Tree hash of the CHIP-0038 revocation layer (the CHIP's `REVOCATION_MOD_HASH`).
pub const REVOCATION_MOD_HASH: [u8; 32] = chia_puzzles::REVOCATION_LAYER_HASH;

/// Tree hash of the offer settlement puzzle (the CHIP's `SETTLEMENT_PAYMENTS_HASH`).
pub const SETTLEMENT_PAYMENTS_HASH: [u8; 32] = chia_puzzles::SETTLEMENT_PAYMENT_HASH;

/// A wrapper W = (asset_id, hidden_ph) ("Wrappers").
///
/// `asset_id` is the 32-byte asset ID of the CAT in the `cat_v2` layer, and
/// `hidden_puzzle_hash` is, for a revocable CAT, the 32-byte hidden puzzle
/// hash of the CHIP-0038 revocation layer, or `None` otherwise.
///
/// Two wrappers are equal when both fields are equal as bytes. Wrappers have
/// no implicit order: the order of a block's wrapper list is the CHIP's,
/// given by [`sort_wrappers`] only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Wrapper {
    /// The CAT's asset ID (the hash of its TAIL).
    pub asset_id: [u8; 32],
    /// The revocation layer's hidden puzzle hash, for a revocable CAT.
    pub hidden_puzzle_hash: Option<[u8; 32]>,
}

impl Wrapper {
    /// The wrapper of a plain CAT: (asset_id, none).
    pub fn cat(asset_id: [u8; 32]) -> Self {
        Self { asset_id, hidden_puzzle_hash: None }
    }

    /// The wrapper of a revocable CAT: (asset_id, hidden_ph).
    pub fn revocable(asset_id: [u8; 32], hidden_puzzle_hash: [u8; 32]) -> Self {
        Self { asset_id, hidden_puzzle_hash: Some(hidden_puzzle_hash) }
    }

    /// h' of wrap(W, h): the tree hash of the `cat_v2` layer's inner puzzle.
    ///
    /// `h` itself without a hidden puzzle hash; otherwise the tree hash of the
    /// revocation layer curried with (`REVOCATION_MOD_HASH`, hidden_ph, h),
    /// all three curried as 32-byte atoms, because the revocation layer holds
    /// the holder's puzzle as a hash.
    pub fn inner_puzzle_hash(&self, h: &[u8; 32]) -> [u8; 32] {
        match self.hidden_puzzle_hash {
            None => *h,
            Some(hidden) => curry_tree_hash(
                TreeHash::new(REVOCATION_MOD_HASH),
                &[
                    tree_hash_atom(&REVOCATION_MOD_HASH),
                    tree_hash_atom(&hidden),
                    tree_hash_atom(h),
                ],
            )
            .to_bytes(),
        }
    }

    /// wrap(W, h): the puzzle hash of a coin with this wrapper whose inner
    /// standard puzzle has tree hash `h`.
    ///
    /// The tree hash of `cat_v2` curried with (`CAT_MOD_HASH`, asset_id, inner
    /// puzzle): the first two are 32-byte atoms, the third is a full puzzle
    /// with tree hash h', so it is passed as a tree hash, not atom-hashed.
    pub fn wrap(&self, h: &[u8; 32]) -> [u8; 32] {
        curry_tree_hash(
            TreeHash::new(CAT_MOD_HASH),
            &[
                tree_hash_atom(&CAT_MOD_HASH),
                tree_hash_atom(&self.asset_id),
                TreeHash::new(self.inner_puzzle_hash(h)),
            ],
        )
        .to_bytes()
    }
}

/// wrap(W, h) for a wrapper that may be none: wrap(none, h) = h.
pub fn wrap(wrapper: Option<&Wrapper>, h: &[u8; 32]) -> [u8; 32] {
    wrapper.map_or(*h, |w| w.wrap(h))
}

/// The distinct wrappers of `wrappers` in the CHIP's order ("Wrapper List of
/// a Block"):
///
/// "The list is given in a fixed, total order: by *asset_id* as bytes, and
/// for one asset ID the wrapper without a hidden puzzle hash first, then by
/// *hidden_ph* as bytes."
///
/// The key is spelled out rather than derived, so the order does not depend
/// on the field order of [`Wrapper`].
pub fn sort_wrappers(wrappers: impl IntoIterator<Item = Wrapper>) -> Vec<Wrapper> {
    let mut sorted: Vec<Wrapper> = wrappers.into_iter().collect();
    sorted.sort_by_key(|w| {
        (
            w.asset_id,
            w.hidden_puzzle_hash.is_some(),
            w.hidden_puzzle_hash.unwrap_or([0u8; 32]),
        )
    });
    sorted.dedup();
    sorted
}

#[cfg(test)]
mod tests {
    use super::*;
    use chia_puzzle_types::cat::CatArgs;

    fn h(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    // Vector 9 (vector_9_cat_payment, outputs[0]), copied from the JSON.
    const V9_ASSET: &str = "a031232e72df4aa270c253a530b9b0d782d46ac7b5dad63c2aa37690bbb37f6d";
    const V9_PH: &str = "df83709ebd837a46717cfb59cc3c75de70606ffb5e3499c202339cf9a5a20dd4";
    const V9_WRAPPED: &str = "cf9f1b5dbf2bd67fa0bb69a554e38c0f2d53877fe565f34f16a16df9f6fa18e5";

    // Vector 11 (vector_11_revocable_cat, outputs[0]), copied from the JSON.
    const V11_ASSET: &str = "c8bd63be5a809f7da4af2ff4c33be96ece3373aa596bec55c60c548c115ed011";
    const V11_HIDDEN: &str = "e5380d52cb3751ed5b07ceb5dc8eaf48335196e6e2847159c77354fad8372c3e";
    const V11_PH: &str = "4d3fbd4e5db29059a9f9e94474510a2e96f9d4017845ab5cea58bed984aa04a1";
    const V11_INNER: &str = "05a3f42711fed22fe7e2000571e6ad35a958a74a16bfb7c68e7829a5f9ef00ef";
    const V11_WRAPPED: &str = "87b7f0ce1f5ed425c958cad384eb45754a7d02c7cbaa42b5f2d929f2a7d6eb4c";
    /// wrap((V11 asset, none), V11 bare puzzle hash): the same hash as a plain CAT.
    const V11_PLAIN_CAT_WRAPPED: &str =
        "5bc561afde1054b263ecb5934acad1c93ed684eaac55b978bf343732619be916";

    #[test]
    fn test_module_hashes_are_the_chips() {
        // CHIP "Eligible CAT Spends" and "Payments through Settlement Coins".
        assert_eq!(
            hex::encode(CAT_MOD_HASH),
            "37bef360ee858133b69d595a906dc45d01af50379dad515eb9518abb7c1d2a7a"
        );
        assert_eq!(
            hex::encode(REVOCATION_MOD_HASH),
            "00848115554ea674131f89f311707a959ad3f4647482648f3fe91ba289131f51"
        );
        assert_eq!(
            hex::encode(SETTLEMENT_PAYMENTS_HASH),
            "cfbfdeed5c4ca2de3d0bf520b9cb4bb7743a359bd2e6a188d19ce7dffc21d3e7"
        );
    }

    #[test]
    fn test_wrap_of_none_is_the_bare_hash() {
        let p = [0x42u8; 32];
        assert_eq!(wrap(None, &p), p);
        let w = Wrapper::cat([0x11; 32]);
        assert_eq!(wrap(Some(&w), &p), w.wrap(&p));
        assert_ne!(w.wrap(&p), p);
        // Without a hidden puzzle hash the inner puzzle hash is h itself.
        assert_eq!(w.inner_puzzle_hash(&p), p);
    }

    #[test]
    fn test_wrap_equals_cat_args_curry_tree_hash() {
        for (asset, p) in [([0x11u8; 32], [0x42u8; 32]), (h(V9_ASSET), h(V9_PH))] {
            let expected = CatArgs::curry_tree_hash(asset.into(), TreeHash::new(p)).to_bytes();
            assert_eq!(Wrapper::cat(asset).wrap(&p), expected);
        }
    }

    #[test]
    fn test_wrap_reproduces_vector_9_and_vector_11() {
        assert_eq!(Wrapper::cat(h(V9_ASSET)).wrap(&h(V9_PH)), h(V9_WRAPPED));

        let revocable = Wrapper::revocable(h(V11_ASSET), h(V11_HIDDEN));
        assert_eq!(revocable.inner_puzzle_hash(&h(V11_PH)), h(V11_INNER));
        assert_eq!(revocable.wrap(&h(V11_PH)), h(V11_WRAPPED));
        // The revocable wrapper is the plain CAT around the revocation layer.
        let inner = TreeHash::new(h(V11_INNER));
        assert_eq!(
            CatArgs::curry_tree_hash(h(V11_ASSET).into(), inner).to_bytes(),
            h(V11_WRAPPED)
        );
        // The same asset without the hidden puzzle hash is another coin.
        assert_eq!(Wrapper::cat(h(V11_ASSET)).wrap(&h(V11_PH)), h(V11_PLAIN_CAT_WRAPPED));
    }

    const A: [u8; 32] = [0x11; 32];
    const B: [u8; 32] = [0x22; 32];
    const H_LOW: [u8; 32] = [0x55; 32];
    const H: [u8; 32] = [0x99; 32];

    /// Every permutation of `items` (Heap's algorithm; small inputs only).
    fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        fn heap<T: Clone>(k: usize, v: &mut Vec<T>, out: &mut Vec<Vec<T>>) {
            if k <= 1 {
                out.push(v.clone());
                return;
            }
            for i in 0..k {
                heap(k - 1, v, out);
                if k.is_multiple_of(2) {
                    v.swap(i, k - 1);
                } else {
                    v.swap(0, k - 1);
                }
            }
        }
        let mut v = items.to_vec();
        let mut out = Vec::new();
        heap(v.len(), &mut v, &mut out);
        out
    }

    #[test]
    fn test_sort_wrappers_chip_order_and_dedup() {
        let input = [
            Wrapper::cat(B),
            Wrapper::revocable(A, H),
            Wrapper::cat(A),
            Wrapper::revocable(A, H_LOW),
            Wrapper::cat(B),
        ];
        let expected = vec![
            Wrapper::cat(A),
            Wrapper::revocable(A, H_LOW),
            Wrapper::revocable(A, H),
            Wrapper::cat(B),
        ];
        assert_eq!(sort_wrappers(input), expected);
        assert_eq!(sort_wrappers(Vec::new()), Vec::<Wrapper>::new());

        // CHIP Required Behavior: one asset ID with and without a hidden
        // puzzle hash lists the one without first, even when the hidden
        // puzzle hash is all zero bytes.
        assert_eq!(
            sort_wrappers([Wrapper::revocable(A, [0u8; 32]), Wrapper::cat(A)]),
            vec![Wrapper::cat(A), Wrapper::revocable(A, [0u8; 32])]
        );
        // The asset ID orders first, whatever the hidden puzzle hashes.
        assert_eq!(
            sort_wrappers([Wrapper::cat(B), Wrapper::revocable(A, [0xff; 32])]),
            vec![Wrapper::revocable(A, [0xff; 32]), Wrapper::cat(B)]
        );
    }

    #[test]
    fn test_sort_wrappers_is_independent_of_input_order() {
        let input = [
            Wrapper::cat(B),
            Wrapper::revocable(A, H),
            Wrapper::cat(A),
            Wrapper::revocable(A, H_LOW),
            Wrapper::cat(B),
        ];
        let expected = sort_wrappers(input);
        let all = permutations(&input);
        assert_eq!(all.len(), 120);
        for order in all {
            assert_eq!(sort_wrappers(order), expected);
        }
    }
}
