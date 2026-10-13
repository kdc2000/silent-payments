use rusqlite::{Connection, params};
use std::io::Cursor;

use golomb_coded_set::{GCSFilterWriter, GCSFilterReader, SipHasher24Builder, M, P};

use sp_common::Wrapper;

use crate::block_reader::ChiaBlockReader;
use crate::grouping::GroupedBlock;
use crate::types::OutputCoin;

/// Tweak data for a single block: (tweak_point_blobs, output_coins).
pub type BlockTweakData = (Vec<Vec<u8>>, Vec<OutputCoin>);

/// Version of the index's table layout, kept in SQLite's `PRAGMA user_version`.
///
/// - 0: an index written before wrapper lists (no `block_wrappers` table, no
///   `block_tweaks.output_coin_ids`), or a new, empty database file.
/// - 1: each block's wrapper list (`block_wrappers`) and each group's output
///   coin IDs, cut-through children included (`block_tweaks.output_coin_ids`).
///
/// A version-0 index that holds blocks is refused, never upgraded in place:
/// it has no wrapper lists, so it would serve every block it holds with an
/// empty one and every CAT payment in those blocks, and every later output of
/// the same group, would be missed without an error anywhere. The operator
/// deletes it and the service reindexes from the configured start height.
/// There is no backfill.
const SCHEMA_VERSION: i32 = 1;

pub struct TweakIndex {
    conn: Connection,
}

impl TweakIndex {
    /// Open or create the service index database.
    /// Creates tables if they don't exist.
    ///
    /// Fails, writing nothing, if the file holds an index of another schema
    /// version that cannot be used (see [`SCHEMA_VERSION`]). The journal mode
    /// is only switched to WAL after that check passes.
    pub fn open(db_path: &std::path::Path) -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open(db_path)?;
        let index = Self { conn };
        index.create_tables()?;
        index.conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
        Ok(index)
    }

    /// Create an in-memory index (for testing).
    pub fn open_in_memory() -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open_in_memory()?;
        let index = Self { conn };
        index.create_tables()?;
        Ok(index)
    }

    /// Check the schema version, then create (or complete) the tables and
    /// record [`SCHEMA_VERSION`].
    ///
    /// A newer version, or version 0 with indexed blocks, is an error and
    /// nothing is written. An empty version-0 index (an earlier build that
    /// never stored a block) is brought to version 1 in one transaction.
    fn create_tables(&self) -> Result<(), Box<dyn std::error::Error>> {
        let version: i32 = self.conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(format!(
                "tweak index schema {version} is newer than this service supports ({SCHEMA_VERSION})"
            )
            .into());
        }
        if version == 0 && self.table_exists("indexed_blocks")? {
            let blocks: i64 =
                self.conn.query_row("SELECT COUNT(*) FROM indexed_blocks", [], |row| row.get(0))?;
            if blocks > 0 {
                return Err(format!(
                    "tweak index predates wrapper lists (schema 0, {blocks} indexed blocks): \
                     delete the index database and restart to reindex from the configured start height"
                )
                .into());
            }
        }

        let tx = self.conn.unchecked_transaction()?;
        tx.execute_batch("
            CREATE TABLE IF NOT EXISTS indexed_blocks (
                height INTEGER PRIMARY KEY,
                block_hash BLOB NOT NULL,
                num_groups INTEGER NOT NULL,
                timestamp INTEGER
            );

            CREATE TABLE IF NOT EXISTS block_tweaks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                height INTEGER NOT NULL,
                group_index INTEGER NOT NULL,
                tweak_point BLOB NOT NULL,
                coin_ids BLOB NOT NULL,
                output_coin_ids BLOB NOT NULL DEFAULT x'',
                FOREIGN KEY (height) REFERENCES indexed_blocks(height)
            );

            CREATE TABLE IF NOT EXISTS block_outputs (
                height INTEGER NOT NULL,
                puzzle_hash BLOB NOT NULL,
                coin_id BLOB NOT NULL,
                amount INTEGER NOT NULL,
                parent_coin_id BLOB NOT NULL,
                PRIMARY KEY (height, coin_id)
            );

            CREATE TABLE IF NOT EXISTS sync_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            INSERT OR IGNORE INTO sync_state (key, value) VALUES ('last_indexed_height', '0');

            CREATE TABLE IF NOT EXISTS block_filters (
                height INTEGER PRIMARY KEY,
                header_hash BLOB NOT NULL,
                filter_data BLOB NOT NULL
            );

            -- The block's wrapper list (CHIP-0057, Wrapper List of a Block),
            -- one row per wrapper in the CHIP's order. `position` is part of
            -- the key because SQLite lets two rows with NULL in a composite
            -- primary key coexist, so (height, asset_id, hidden_puzzle_hash)
            -- could not keep a list free of duplicates.
            CREATE TABLE IF NOT EXISTS block_wrappers (
                height INTEGER NOT NULL,
                position INTEGER NOT NULL,
                asset_id BLOB NOT NULL,
                hidden_puzzle_hash BLOB,
                PRIMARY KEY (height, position)
            );

            CREATE INDEX IF NOT EXISTS idx_block_tweaks_height ON block_tweaks(height);
            CREATE INDEX IF NOT EXISTS idx_block_outputs_height ON block_outputs(height);
            CREATE INDEX IF NOT EXISTS idx_block_wrappers_height ON block_wrappers(height);
        ")?;

        // An empty index from an earlier build has block_tweaks without the
        // per-group output IDs; CREATE TABLE IF NOT EXISTS left it as it was.
        let has_output_ids = {
            let mut stmt = tx.prepare("PRAGMA table_info(block_tweaks)")?;
            let names: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<_, _>>()?;
            names.iter().any(|name| name == "output_coin_ids")
        };
        if !has_output_ids {
            tx.execute_batch(
                "ALTER TABLE block_tweaks ADD COLUMN output_coin_ids BLOB NOT NULL DEFAULT x''",
            )?;
        }

        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
        tx.commit()?;
        Ok(())
    }

    fn table_exists(&self, table: &str) -> Result<bool, Box<dyn std::error::Error>> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name=?",
            [table],
            |row| row.get(0),
        )?)
    }

    /// Get the last indexed block height. Returns 0 if no blocks indexed yet.
    pub fn get_last_indexed_height(&self) -> Result<u32, Box<dyn std::error::Error>> {
        let height: String = self.conn.query_row(
            "SELECT value FROM sync_state WHERE key='last_indexed_height'",
            [],
            |row| row.get(0),
        )?;
        Ok(height.parse::<u32>()?)
    }

    /// Get the minimum indexed block height, or None if no blocks indexed.
    pub fn get_min_indexed_height(&self) -> Result<Option<u32>, Box<dyn std::error::Error>> {
        let height: Option<u32> = self.conn.query_row(
            "SELECT MIN(height) FROM indexed_blocks",
            [],
            |row| row.get(0),
        )?;
        Ok(height)
    }

    /// On an index that has indexed nothing yet (`last_indexed_height` 0),
    /// make `start` (`--start-height`) the first height the indexer indexes,
    /// that block included: `last_indexed_height` is set to the height
    /// before it. Returns whether the index was changed; an index already in
    /// use is left where it is.
    pub fn apply_start_height(&self, start: u32) -> Result<bool, Box<dyn std::error::Error>> {
        if self.get_last_indexed_height()? != 0 {
            return Ok(false);
        }
        self.set_last_indexed_height(start.saturating_sub(1))?;
        Ok(true)
    }

    /// The height the indexer indexes next: the one after
    /// `last_indexed_height`.
    pub fn next_height_to_index(&self) -> Result<u32, Box<dyn std::error::Error>> {
        Ok(self.get_last_indexed_height()?.saturating_add(1))
    }

    /// The heights the indexer indexes in a poll that sees the chain at
    /// `peak`: from [`next_height_to_index`](Self::next_height_to_index) to
    /// `peak`, both included (empty when the index is already at `peak`).
    ///
    /// An error reading the index position is returned, never replaced by a
    /// default height: indexing from height 1 over an index in use would
    /// store every block again (duplicating its tweak rows), bring back the
    /// blocks below `--start-height` and push them all to subscribers.
    pub fn heights_to_index(
        &self,
        peak: u32,
    ) -> Result<std::ops::RangeInclusive<u32>, Box<dyn std::error::Error>> {
        Ok(self.next_height_to_index()?..=peak)
    }

    /// Set the last indexed height.
    pub fn set_last_indexed_height(&self, height: u32) -> Result<(), Box<dyn std::error::Error>> {
        self.conn.execute(
            "UPDATE sync_state SET value=? WHERE key='last_indexed_height'",
            [height.to_string()],
        )?;
        Ok(())
    }

    /// Store a processed block's tweak data and outputs.
    /// Updates last_indexed_height atomically.
    pub fn store_block(&mut self, block: &GroupedBlock) -> Result<(), Box<dyn std::error::Error>> {
        let tx = self.conn.transaction()?;

        // Insert indexed_blocks record
        tx.execute(
            "INSERT OR REPLACE INTO indexed_blocks (height, block_hash, num_groups, timestamp) VALUES (?1, ?2, ?3, ?4)",
            params![
                block.height,
                block.header_hash.as_ref(),
                block.groups.len() as u32,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
            ],
        )?;

        // Insert tweak data for each group
        for (group_idx, group) in block.groups.iter().enumerate() {
            if let Some(ref tweak_point) = group.tweak_point {
                // Serialize coin_ids as concatenated 32-byte blobs
                let coin_ids_blob: Vec<u8> = group.coin_ids.iter()
                    .flat_map(|id| id.as_ref().iter().copied())
                    .collect();
                // The group's outputs (cut-through children included), same encoding.
                let output_ids_blob: Vec<u8> = group.outputs.iter()
                    .flat_map(|o| o.coin_id.as_ref().iter().copied())
                    .collect();

                tx.execute(
                    "INSERT INTO block_tweaks (height, group_index, tweak_point, coin_ids, output_coin_ids) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        block.height,
                        group_idx as u32,
                        tweak_point.to_bytes().as_ref(),
                        coin_ids_blob,
                        output_ids_blob,
                    ],
                )?;
            }
        }

        // Insert output coins
        for output in &block.outputs {
            tx.execute(
                "INSERT OR REPLACE INTO block_outputs (height, puzzle_hash, coin_id, amount, parent_coin_id) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    block.height,
                    output.puzzle_hash.as_ref(),
                    output.coin_id.as_ref(),
                    output.amount as i64,
                    output.parent_coin_id.as_ref(),
                ],
            )?;
        }

        // Wrapper list, in the order the block carries it (the CHIP's order).
        // A re-stored height replaces its list rather than merging into it.
        tx.execute("DELETE FROM block_wrappers WHERE height = ?", [block.height])?;
        for (position, wrapper) in block.wrappers.iter().enumerate() {
            tx.execute(
                "INSERT INTO block_wrappers (height, position, asset_id, hidden_puzzle_hash) VALUES (?1, ?2, ?3, ?4)",
                params![
                    block.height,
                    position as u32,
                    wrapper.asset_id.as_slice(),
                    wrapper.hidden_puzzle_hash.as_ref().map(|h| h.as_slice()),
                ],
            )?;
        }

        // Update sync state
        tx.execute(
            "UPDATE sync_state SET value=?1 WHERE key='last_indexed_height'",
            params![block.height.to_string()],
        )?;

        tx.commit()?;
        Ok(())
    }

    /// Read the wrapper list stored for a block height, in stored order (the
    /// CHIP's order). A height without wrappers, or not indexed, gives `[]`.
    ///
    /// A stored field that is not 32 bytes is an error naming the height:
    /// the index is damaged, and serving a shortened list would silently
    /// miss payments.
    pub fn get_block_wrappers(&self, height: u32) -> Result<Vec<Wrapper>, Box<dyn std::error::Error>> {
        let mut stmt = self.conn.prepare(
            "SELECT asset_id, hidden_puzzle_hash FROM block_wrappers WHERE height=? ORDER BY position",
        )?;
        let rows = stmt.query_map([height], |row| {
            let asset_id: Vec<u8> = row.get(0)?;
            let hidden: Option<Vec<u8>> = row.get(1)?;
            Ok((asset_id, hidden))
        })?;

        let to_32 = |blob: Vec<u8>, what: &str| -> Result<[u8; 32], Box<dyn std::error::Error>> {
            let len = blob.len();
            blob.try_into().map_err(|_| {
                format!("block_wrappers at height {height}: {what} is {len} bytes, expected 32").into()
            })
        };
        let mut wrappers = Vec::new();
        for row in rows {
            let (asset_id, hidden) = row?;
            wrappers.push(Wrapper {
                asset_id: to_32(asset_id, "asset_id")?,
                hidden_puzzle_hash: hidden
                    .map(|h| to_32(h, "hidden_puzzle_hash"))
                    .transpose()?,
            });
        }
        Ok(wrappers)
    }

    /// Read tweak data for a specific block height.
    /// Returns (tweak_points, outputs) where tweak_points are 48-byte G1 blobs.
    ///
    /// A stored output field that is not 32 bytes is an error naming the
    /// height and column: the index is damaged.
    pub fn get_block_tweaks(&self, height: u32) -> Result<Option<BlockTweakData>, Box<dyn std::error::Error>> {
        // Check if block is indexed
        let exists: bool = self.conn.query_row(
            "SELECT COUNT(*) > 0 FROM indexed_blocks WHERE height=?",
            [height],
            |row| row.get(0),
        )?;
        if !exists {
            return Ok(None);
        }

        // Read tweaks
        let mut stmt = self.conn.prepare(
            "SELECT tweak_point FROM block_tweaks WHERE height=? ORDER BY group_index"
        )?;
        let tweaks: Vec<Vec<u8>> = stmt.query_map([height], |row| {
            let blob: Vec<u8> = row.get(0)?;
            Ok(blob)
        })?.collect::<Result<_, _>>()?;

        // Read outputs
        let mut stmt = self.conn.prepare(
            "SELECT puzzle_hash, coin_id, amount, parent_coin_id FROM block_outputs WHERE height=?"
        )?;
        let rows = stmt.query_map([height], |row| {
            let ph: Vec<u8> = row.get(0)?;
            let cid: Vec<u8> = row.get(1)?;
            let amt: i64 = row.get(2)?;
            let pcid: Vec<u8> = row.get(3)?;
            Ok((ph, cid, amt, pcid))
        })?;
        let to_32 = |blob: Vec<u8>, what: &str| -> Result<[u8; 32], Box<dyn std::error::Error>> {
            let len = blob.len();
            blob.try_into().map_err(|_| {
                format!("block_outputs at height {height}: {what} is {len} bytes, expected 32").into()
            })
        };
        let mut outputs = Vec::new();
        for row in rows {
            let (ph, cid, amt, pcid) = row?;
            outputs.push(OutputCoin {
                puzzle_hash: to_32(ph, "puzzle_hash")?.into(),
                coin_id: to_32(cid, "coin_id")?.into(),
                amount: amt as u64,
                parent_coin_id: to_32(pcid, "parent_coin_id")?.into(),
            });
        }

        Ok(Some((tweaks, outputs)))
    }

    /// Store a GCS filter for a block height.
    pub fn store_block_filter(
        &mut self,
        height: u32,
        header_hash: &[u8; 32],
        filter_data: &[u8],
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.conn.execute(
            "INSERT OR REPLACE INTO block_filters (height, header_hash, filter_data) VALUES (?1, ?2, ?3)",
            params![height, header_hash.as_slice(), filter_data],
        )?;
        Ok(())
    }

    /// Get the GCS filter for a block height.
    /// Returns Some((header_hash, filter_data)) or None if not found.
    #[allow(clippy::type_complexity)]
    pub fn get_block_filter(
        &self,
        height: u32,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, Box<dyn std::error::Error>> {
        let result = self.conn.query_row(
            "SELECT header_hash, filter_data FROM block_filters WHERE height=?",
            [height],
            |row| {
                let hh: Vec<u8> = row.get(0)?;
                let fd: Vec<u8> = row.get(1)?;
                Ok((hh, fd))
            },
        );
        match result {
            Ok((hh, fd)) => Ok(Some((hh, fd))),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Get the output coin IDs of each tweak group at a given height: one
    /// entry per stored tweak point, in group_index order (the order of
    /// [`TweakIndex::get_block_tweaks`]'s tweak points).
    ///
    /// A blob whose length is not a multiple of 32 is an error naming the
    /// height and group: the index is damaged, and dropping the partial ID
    /// could drop the tweak point of a group whose lost output is unspent.
    fn get_tweak_output_ids(
        &self,
        height: u32,
    ) -> Result<Vec<Vec<[u8; 32]>>, Box<dyn std::error::Error>> {
        let mut stmt = self.conn.prepare(
            "SELECT group_index, output_coin_ids FROM block_tweaks WHERE height=? ORDER BY group_index",
        )?;
        let rows = stmt.query_map([height], |row| {
            let group_index: i64 = row.get(0)?;
            let blob: Vec<u8> = row.get(1)?;
            Ok((group_index, blob))
        })?;

        let mut result = Vec::new();
        for row in rows {
            let (group_index, blob) = row?;
            if blob.len() % 32 != 0 {
                return Err(format!(
                    "block_tweaks at height {height}, group {group_index}: output_coin_ids is {} bytes, \
                     not a multiple of 32",
                    blob.len()
                )
                .into());
            }
            let ids = blob
                .chunks_exact(32)
                .map(|chunk| <[u8; 32]>::try_from(chunk).expect("chunks_exact(32) yields 32 bytes"))
                .collect();
            result.push(ids);
        }
        Ok(result)
    }

    /// Get block tweaks with UTXO-awareness ("cut-through"): a group's tweak
    /// point is omitted only when every output of that group has been spent.
    ///
    /// A tweak point only matters to a scanner through the coins of its
    /// group's outputs, so a group whose outputs are all spent can no longer
    /// lead to a spendable coin. A group that created no coin at all is
    /// omitted for the same reason.
    ///
    /// A group's outputs are the set stored with its tweak point
    /// (`output_coin_ids`, from [`crate::grouping::SpendGroup::outputs`]): the
    /// children of the group's coins plus the children of every spend whose
    /// puzzle announcement a coin of the group asserts (CHIP-0057 Appendix A).
    /// So a payment made through a settlement coin, whose parent is not a
    /// group coin, keeps its group while it is unspent.
    ///
    /// An output is spent when the full node's `coin_record` has a non-zero
    /// `spent_index` for its coin ID.
    ///
    /// Every doubt keeps the tweak point: an output the full node does not
    /// know counts as unspent, and if the stored output sets do not line up
    /// with the tweak points every tweak point is returned. Returning too much
    /// is safe; returning too little loses payments. A damaged output-ID blob
    /// is an error naming the row (served as an error for that height), never
    /// a silently shortened output set.
    ///
    /// The output list is returned unfiltered.
    pub fn get_block_tweaks_utxo_aware(
        &self,
        height: u32,
        chia_reader: &ChiaBlockReader,
    ) -> Result<Option<BlockTweakData>, Box<dyn std::error::Error>> {
        let data = self.get_block_tweaks(height)?;
        let (tweaks, outputs) = match data {
            Some(d) => d,
            None => return Ok(None),
        };

        if tweaks.is_empty() {
            return Ok(Some((tweaks, outputs)));
        }

        // Output coin IDs per tweak, in the same order.
        let group_output_ids = self.get_tweak_output_ids(height)?;
        if group_output_ids.len() != tweaks.len() {
            return Ok(Some((tweaks, outputs)));
        }

        // Spend status of every group output, asked once per coin.
        let mut all_ids: Vec<[u8; 32]> = group_output_ids.iter().flatten().copied().collect();
        all_ids.sort_unstable();
        all_ids.dedup();
        let spent_map = chia_reader.check_coins_spent(&all_ids)?;
        let is_spent = |coin_id: &[u8; 32]| matches!(spent_map.get(coin_id), Some(Some(_)));

        let filtered_tweaks = tweaks
            .into_iter()
            .zip(&group_output_ids)
            .filter(|(_, ids)| ids.iter().any(|id| !is_spent(id)))
            .map(|(tweak, _)| tweak)
            .collect();

        Ok(Some((filtered_tweaks, outputs)))
    }

    /// Get all indexed block heights, sorted ascending.
    pub fn get_indexed_heights(&self) -> Result<Vec<u32>, Box<dyn std::error::Error>> {
        let mut stmt = self.conn.prepare(
            "SELECT height FROM indexed_blocks ORDER BY height"
        )?;
        let heights: Vec<u32> = stmt.query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        Ok(heights)
    }

    /// Get all coin_ids from block_outputs for a given height.
    ///
    /// A stored coin_id that is not 32 bytes is an error naming the height
    /// and the row: the index is damaged.
    pub fn get_block_coin_ids(&self, height: u32) -> Result<Vec<[u8; 32]>, Box<dyn std::error::Error>> {
        let mut stmt = self.conn.prepare(
            "SELECT rowid, coin_id FROM block_outputs WHERE height = ?"
        )?;
        let rows = stmt.query_map([height], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut coin_ids = Vec::new();
        for row in rows {
            let (rowid, blob) = row?;
            let len = blob.len();
            let coin_id: [u8; 32] = blob.try_into().map_err(|_| {
                format!(
                    "block_outputs at height {height}, row {rowid}: coin_id is {len} bytes, \
                     expected 32"
                )
            })?;
            coin_ids.push(coin_id);
        }
        Ok(coin_ids)
    }

    /// Delete all data for a single block (tweaks, outputs, wrapper list,
    /// filters, indexed_blocks).
    /// Does NOT update sync_state -- pruning doesn't affect sync position.
    pub fn delete_block(&mut self, height: u32) -> Result<(), Box<dyn std::error::Error>> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM block_tweaks WHERE height = ?", [height])?;
        tx.execute("DELETE FROM block_outputs WHERE height = ?", [height])?;
        tx.execute("DELETE FROM block_wrappers WHERE height = ?", [height])?;
        tx.execute("DELETE FROM block_filters WHERE height = ?", [height])?;
        tx.execute("DELETE FROM indexed_blocks WHERE height = ?", [height])?;
        tx.commit()?;
        Ok(())
    }

    /// Delete the tweak data, outputs, wrapper lists and index entries of all
    /// blocks above a given height, and set `last_indexed_height` to it.
    ///
    /// NOT wired into the service: reorg handling is not implemented, and
    /// nothing outside this module's tests calls this. It is a building block
    /// for it. Unlike [`TweakIndex::delete_block`] it leaves the blocks' compact
    /// filters (`block_filters`) in place.
    pub fn rollback_above(&mut self, height: u32) -> Result<(), Box<dyn std::error::Error>> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM block_tweaks WHERE height > ?", [height])?;
        tx.execute("DELETE FROM block_outputs WHERE height > ?", [height])?;
        tx.execute("DELETE FROM block_wrappers WHERE height > ?", [height])?;
        tx.execute("DELETE FROM indexed_blocks WHERE height > ?", [height])?;
        tx.execute(
            "UPDATE sync_state SET value=?1 WHERE key='last_indexed_height'",
            params![height.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }
}

/// Build a GCS (Golomb-Coded Set) filter from puzzle hashes using BIP-158 parameters.
///
/// Uses the block header hash to derive SipHash keys (k0, k1 from first 16 bytes).
/// Parameters: P=19, M=784931 (BIP-158 standard).
pub fn build_gcs_filter(header_hash: &[u8; 32], puzzle_hashes: &[[u8; 32]]) -> Vec<u8> {
    let k0 = u64::from_le_bytes(header_hash[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(header_hash[8..16].try_into().unwrap());
    let hasher = SipHasher24Builder::new(k0, k1);

    let mut buf = Vec::new();
    {
        let mut writer = GCSFilterWriter::new(&mut buf, hasher, M, P);
        for ph in puzzle_hashes {
            writer.add_element(ph.as_slice());
        }
        writer.finish().unwrap();
    }
    buf
}

/// Check if any of the candidate puzzle hashes match a GCS filter.
///
/// Returns true if any candidate is likely in the filter (BIP-158 false-positive rate applies).
///
/// Fails closed: a filter that cannot be decoded is treated as "may match"
/// and returns true, never "no match". That covers a filter too short to hold
/// its 8-byte element count, an element count the data cannot possibly hold,
/// and any error while decoding. A caller that skips work on `false` therefore
/// never skips because of a damaged filter.
pub fn check_gcs_filter(
    filter_bytes: &[u8],
    header_hash: &[u8; 32],
    candidates: &[[u8; 32]],
) -> bool {
    if candidates.is_empty() {
        return false; // nothing to look for
    }

    // The filter starts with the element count N as 8 little-endian bytes.
    // (The reader itself would treat a missing count as an empty filter.)
    let Some(count_bytes) = filter_bytes.first_chunk::<8>() else {
        return true;
    };
    let n_elements = u64::from_le_bytes(*count_bytes);
    // Each element takes at least P + 1 bits; N * M must fit the hash range.
    let payload_bits = (filter_bytes.len() as u64 - 8) * 8;
    let min_bits = n_elements.checked_mul(u64::from(P) + 1);
    if n_elements.checked_mul(M).is_none() || min_bits.is_none_or(|bits| bits > payload_bits) {
        return true;
    }

    let k0 = u64::from_le_bytes(header_hash[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(header_hash[8..16].try_into().unwrap());
    let hasher = SipHasher24Builder::new(k0, k1);

    let reader = GCSFilterReader::new(hasher, M, P);
    let mut cursor = Cursor::new(filter_bytes);
    let candidate_slices: Vec<&[u8]> = candidates.iter().map(|c| c.as_slice()).collect();
    reader
        .match_any(&mut cursor, &mut candidate_slices.into_iter())
        .unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chia_protocol::Bytes32;
    use rusqlite::Connection;

    fn make_test_block(height: u32) -> GroupedBlock {
        let header_hash: Bytes32 = [height as u8; 32].into();
        GroupedBlock {
            height,
            header_hash,
            groups: vec![], // Empty groups for basic persistence test
            outputs: vec![
                OutputCoin {
                    puzzle_hash: [1u8; 32].into(),
                    coin_id: [2u8; 32].into(),
                    amount: 1000,
                    parent_coin_id: [3u8; 32].into(),
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn test_create_and_resume() {
        let mut index = TweakIndex::open_in_memory().unwrap();

        // Initial state: last indexed height is 0
        assert_eq!(index.get_last_indexed_height().unwrap(), 0);

        // Store a block
        let block = make_test_block(100);
        index.store_block(&block).unwrap();

        // Last indexed height should update
        assert_eq!(index.get_last_indexed_height().unwrap(), 100);

        // Store another block
        let block2 = make_test_block(101);
        index.store_block(&block2).unwrap();
        assert_eq!(index.get_last_indexed_height().unwrap(), 101);
    }

    #[test]
    fn test_start_height_block_itself_is_indexed() {
        let mut index = TweakIndex::open_in_memory().unwrap();
        assert!(index.apply_start_height(500).unwrap());
        assert_eq!(index.next_height_to_index().unwrap(), 500, "the block at --start-height is indexed");

        index.store_block(&make_test_block(500)).unwrap();
        assert_eq!(index.next_height_to_index().unwrap(), 501);
        assert!(!index.apply_start_height(500).unwrap(), "an index in use is not moved");
        assert!(!index.apply_start_height(900).unwrap());
        assert_eq!(index.next_height_to_index().unwrap(), 501);

        // The lowest start heights.
        for start in [0, 1] {
            let index = TweakIndex::open_in_memory().unwrap();
            index.apply_start_height(start).unwrap();
            assert_eq!(index.next_height_to_index().unwrap(), 1, "start {start}");
        }
    }

    #[test]
    fn test_unreadable_index_position_is_an_error_not_a_restart_at_height_1() {
        let mut index = TweakIndex::open_in_memory().unwrap();
        assert!(index.apply_start_height(500).unwrap());
        assert_eq!(index.heights_to_index(600).unwrap(), 500..=600, "the start block is included");
        index.store_block(&make_test_block(500)).unwrap();
        assert_eq!(index.heights_to_index(600).unwrap(), 501..=600);
        assert!(index.heights_to_index(500).unwrap().is_empty());

        // A stored position that is not a height.
        index.conn.execute(
            "UPDATE sync_state SET value = 'garbage' WHERE key = 'last_indexed_height'",
            [],
        ).unwrap();
        if let Ok(heights) = index.heights_to_index(600) {
            panic!("an unreadable index position must be an error, not the heights {heights:?}");
        }
        let stored: String = index.conn.query_row(
            "SELECT value FROM sync_state WHERE key = 'last_indexed_height'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(stored, "garbage", "the stored position is not moved");

        // No stored position at all.
        index.conn.execute("DELETE FROM sync_state WHERE key = 'last_indexed_height'", []).unwrap();
        if let Ok(heights) = index.heights_to_index(600) {
            panic!("a missing index position must be an error, not the heights {heights:?}");
        }
    }

    #[test]
    fn test_store_and_read_outputs() {
        let mut index = TweakIndex::open_in_memory().unwrap();

        let block = make_test_block(50);
        index.store_block(&block).unwrap();

        let result = index.get_block_tweaks(50).unwrap();
        assert!(result.is_some());
        let (tweaks, outputs) = result.unwrap();
        assert_eq!(tweaks.len(), 0); // No groups in test block
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].amount, 1000);
        assert_eq!(outputs[0].puzzle_hash.as_ref(), &[1u8; 32]);
    }

    #[test]
    fn test_rollback() {
        let mut index = TweakIndex::open_in_memory().unwrap();

        index.store_block(&make_test_block(100)).unwrap();
        index.store_block(&make_test_block(101)).unwrap();
        index.store_block(&make_test_block(102)).unwrap();

        assert_eq!(index.get_last_indexed_height().unwrap(), 102);

        // Rollback above 100
        index.rollback_above(100).unwrap();
        assert_eq!(index.get_last_indexed_height().unwrap(), 100);

        // Block 101 and 102 should be gone
        assert!(index.get_block_tweaks(101).unwrap().is_none());
        assert!(index.get_block_tweaks(102).unwrap().is_none());

        // Block 100 should still exist
        assert!(index.get_block_tweaks(100).unwrap().is_some());
    }

    #[test]
    fn test_nonexistent_block() {
        let index = TweakIndex::open_in_memory().unwrap();
        assert!(index.get_block_tweaks(999).unwrap().is_none());
    }

    // --- GCS filter tests ---

    #[test]
    fn test_gcs_filter_deterministic() {
        let header_hash = [42u8; 32];
        let ph1 = [1u8; 32];
        let ph2 = [2u8; 32];

        let filter1 = build_gcs_filter(&header_hash, &[ph1, ph2]);
        let filter2 = build_gcs_filter(&header_hash, &[ph1, ph2]);
        assert_eq!(filter1, filter2, "GCS filter should be deterministic");
        assert!(!filter1.is_empty());
    }

    #[test]
    fn test_gcs_filter_match_included() {
        let header_hash = [42u8; 32];
        let ph1 = [1u8; 32];
        let ph2 = [2u8; 32];

        let filter = build_gcs_filter(&header_hash, &[ph1, ph2]);
        assert!(check_gcs_filter(&filter, &header_hash, &[ph1]));
        assert!(check_gcs_filter(&filter, &header_hash, &[ph2]));
    }

    #[test]
    fn test_gcs_filter_no_match_excluded() {
        let header_hash = [42u8; 32];
        let ph1 = [1u8; 32];
        let ph2 = [2u8; 32];
        let ph_other = [99u8; 32];

        let filter = build_gcs_filter(&header_hash, &[ph1, ph2]);
        // With P=19, M=784931, false positive rate is ~1/784931, so this should almost never match
        assert!(!check_gcs_filter(&filter, &header_hash, &[ph_other]));
    }

    #[test]
    fn test_gcs_filter_undecodable_fails_closed() {
        let header_hash = [42u8; 32];
        let ph1 = [1u8; 32];
        let ph2 = [2u8; 32];
        let absent = [99u8; 32];
        let filter = build_gcs_filter(&header_hash, &[ph1, ph2]);
        assert!(!check_gcs_filter(&filter, &header_hash, &[absent]), "intact filter: no match");

        // Empty, and too short to hold the 8-byte element count.
        assert!(check_gcs_filter(&[], &header_hash, &[absent]));
        assert!(check_gcs_filter(&filter[..5], &header_hash, &[absent]));

        // Element count present but the encoded elements are cut off.
        assert!(check_gcs_filter(&filter[..8], &header_hash, &[absent]));
        assert!(check_gcs_filter(&filter[..filter.len() - 3], &header_hash, &[absent]));

        // An element count the data cannot hold (and that overflows N * M).
        let mut huge_count = filter.clone();
        huge_count[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(check_gcs_filter(&huge_count, &header_hash, &[absent]));
        let mut too_many = filter.clone();
        too_many[..8].copy_from_slice(&1_000u64.to_le_bytes());
        assert!(check_gcs_filter(&too_many, &header_hash, &[absent]));
    }

    #[test]
    fn test_gcs_filter_decode_error_fails_closed() {
        // 50 elements, last two bytes cut off: the element count and the size
        // look plausible, and decoding only fails when the reader runs off the
        // end. 200 absent candidates force it to read every element.
        let header_hash = [7u8; 32];
        let members: Vec<[u8; 32]> = (0u8..50).map(|i| [i; 32]).collect();
        let absent: Vec<[u8; 32]> = (0u8..200)
            .map(|i| {
                let mut c = [0xF0u8; 32];
                c[0] = i;
                c[1] = 0xAB;
                c
            })
            .collect();
        let filter = build_gcs_filter(&header_hash, &members);
        assert!(!check_gcs_filter(&filter, &header_hash, &absent), "intact filter: no match");

        let truncated = &filter[..filter.len() - 2];
        assert!(
            check_gcs_filter(truncated, &header_hash, &absent),
            "a filter that fails to decode must be treated as a possible match"
        );
    }

    #[test]
    fn test_gcs_filter_valid_empty_filter_and_empty_query_do_not_match() {
        let header_hash = [42u8; 32];
        // A well-formed filter over zero elements is decodable: no match.
        let empty = build_gcs_filter(&header_hash, &[]);
        assert!(!check_gcs_filter(&empty, &header_hash, &[[1u8; 32]]));
        // No candidates: nothing can match, whatever the filter.
        assert!(!check_gcs_filter(&[], &header_hash, &[]));
    }

    // --- block_filters CRUD tests ---

    #[test]
    fn test_block_filters_table_created() {
        let index = TweakIndex::open_in_memory().unwrap();
        // Table should exist -- query should not error
        let count: u32 = index.conn.query_row(
            "SELECT COUNT(*) FROM block_filters",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn test_store_and_get_block_filter() {
        let mut index = TweakIndex::open_in_memory().unwrap();
        let header_hash = [7u8; 32];
        let filter_data = vec![1, 2, 3, 4, 5];

        index.store_block_filter(100, &header_hash, &filter_data).unwrap();

        let result = index.get_block_filter(100).unwrap();
        assert!(result.is_some());
        let (hh, fd) = result.unwrap();
        assert_eq!(hh, header_hash.to_vec());
        assert_eq!(fd, filter_data);
    }

    #[test]
    fn test_get_block_filter_nonexistent() {
        let index = TweakIndex::open_in_memory().unwrap();
        let result = index.get_block_filter(999).unwrap();
        assert!(result.is_none());
    }

    // --- UTXO-aware query tests ---

    /// A full-node `coin_record` table holding the given (coin id, spent_index)
    /// rows; spent_index 0 means unspent.
    fn mock_chia_reader(coins: &[([u8; 32], u32)]) -> ChiaBlockReader {
        let chia_conn = rusqlite::Connection::open_in_memory().unwrap();
        chia_conn.execute_batch(
            "CREATE TABLE coin_record (
                coin_name BLOB NOT NULL,
                confirmed_index INTEGER,
                spent_index INTEGER,
                coinbase INTEGER,
                puzzle_hash BLOB,
                coin_parent BLOB,
                amount BLOB,
                timestamp INTEGER
            );"
        ).unwrap();
        for (coin_id, spent_index) in coins {
            chia_conn.execute(
                "INSERT INTO coin_record (coin_name, confirmed_index, spent_index, coinbase, puzzle_hash, coin_parent, amount, timestamp)
                 VALUES (?1, 50, ?2, 0, ?3, ?3, X'00', 0)",
                rusqlite::params![coin_id.as_slice(), spent_index, [0u8; 32].as_slice()],
            ).unwrap();
        }
        ChiaBlockReader::from_connection(chia_conn)
    }

    fn tweak_for(seed: u8) -> chia_bls::PublicKey {
        chia_bls::SecretKey::from_seed(&[seed; 32]).public_key()
    }

    fn group(index: usize, tweak: chia_bls::PublicKey, coin_ids: &[[u8; 32]]) -> crate::grouping::SpendGroup {
        crate::grouping::SpendGroup {
            spend_indices: vec![index],
            a_sum: tweak,
            tweak_point: Some(tweak),
            coin_ids: coin_ids.iter().map(|id| Bytes32::from(*id)).collect(),
            ..Default::default()
        }
    }

    fn output(coin_id: [u8; 32], parent: [u8; 32]) -> OutputCoin {
        OutputCoin {
            puzzle_hash: [0x11u8; 32].into(),
            coin_id: coin_id.into(),
            amount: 1000,
            parent_coin_id: parent.into(),
        }
    }

    /// Give each group the block outputs whose parent is one of its coins:
    /// the group's outputs when no settlement coin is involved.
    fn with_children_as_outputs(mut block: GroupedBlock) -> GroupedBlock {
        for group in &mut block.groups {
            group.outputs = block
                .outputs
                .iter()
                .filter(|o| group.coin_ids.contains(&o.parent_coin_id))
                .cloned()
                .collect();
        }
        block
    }

    #[test]
    fn test_utxo_aware_keeps_group_with_unspent_output_and_drops_fully_spent_group() {
        let mut index = TweakIndex::open_in_memory().unwrap();

        // Input coins of the groups. All of them are spent in this block, as
        // input coins always are; that must not decide anything.
        let in_a = [0xA0u8; 32];
        let in_b = [0xB0u8; 32];
        let in_c1 = [0xC1u8; 32];
        let in_c2 = [0xC2u8; 32];
        let in_d = [0xD0u8; 32];
        let in_e = [0xE0u8; 32];

        // Outputs, by the group that created them.
        let out_a1 = [0xA1u8; 32]; // spent
        let out_a2 = [0xA2u8; 32]; // spent
        let out_b1 = [0xB1u8; 32]; // spent
        let out_b2 = [0xB2u8; 32]; // UNSPENT
        let out_c = [0xC3u8; 32]; //  UNSPENT, created by the second coin of a 2-coin group
        let out_d = [0xD1u8; 32]; //  not known to the full node

        let (t_a, t_b, t_c, t_d, t_e) =
            (tweak_for(1), tweak_for(2), tweak_for(3), tweak_for(4), tweak_for(5));

        let block = with_children_as_outputs(GroupedBlock {
            height: 100,
            header_hash: [1u8; 32].into(),
            groups: vec![
                group(0, t_a, &[in_a]),         // every output spent        -> dropped
                group(1, t_b, &[in_b]),         // one output still unspent  -> kept
                group(2, t_c, &[in_c1, in_c2]), // multi-input, unspent out  -> kept
                group(3, t_d, &[in_d]),         // output status unknown     -> kept
                group(4, t_e, &[in_e]),         // created no coin           -> dropped
            ],
            outputs: vec![
                output(out_a1, in_a),
                output(out_a2, in_a),
                output(out_b1, in_b),
                output(out_b2, in_b),
                output(out_c, in_c2),
                output(out_d, in_d),
            ],
            ..Default::default()
        });
        index.store_block(&block).unwrap();

        let chia_reader = mock_chia_reader(&[
            (in_a, 100), (in_b, 100), (in_c1, 100), (in_c2, 100), (in_d, 100), (in_e, 100),
            (out_a1, 150), (out_a2, 200),
            (out_b1, 150), (out_b2, 0),
            (out_c, 0),
        ]);

        let (tweaks, outputs) = index.get_block_tweaks_utxo_aware(100, &chia_reader).unwrap().unwrap();

        let expected: Vec<Vec<u8>> =
            [t_b, t_c, t_d].iter().map(|t| t.to_bytes().to_vec()).collect();
        assert_eq!(tweaks, expected, "kept: unspent output (B, C) and unknown output (D)");
        assert_eq!(outputs.len(), 6, "the output list is not filtered");

        // The plain query still returns all five.
        assert_eq!(index.get_block_tweaks(100).unwrap().unwrap().0.len(), 5);
    }

    #[test]
    fn test_utxo_aware_group_is_dropped_once_its_last_output_is_spent() {
        let mut index = TweakIndex::open_in_memory().unwrap();
        let input = [0xA0u8; 32];
        let out1 = [0xA1u8; 32];
        let out2 = [0xA2u8; 32];
        let tweak = tweak_for(9);
        index.store_block(&with_children_as_outputs(GroupedBlock {
            height: 7,
            header_hash: [7u8; 32].into(),
            groups: vec![group(0, tweak, &[input])],
            outputs: vec![output(out1, input), output(out2, input)],
            ..Default::default()
        })).unwrap();

        let count = |coins: &[([u8; 32], u32)]| {
            index.get_block_tweaks_utxo_aware(7, &mock_chia_reader(coins)).unwrap().unwrap().0.len()
        };
        // The input coin being spent (it always is) drops nothing.
        assert_eq!(count(&[(input, 7), (out1, 0), (out2, 0)]), 1);
        assert_eq!(count(&[(input, 7), (out1, 9), (out2, 0)]), 1);
        assert_eq!(count(&[(input, 7), (out1, 9), (out2, 12)]), 0);
    }

    /// A group whose own child is spent but that also owns, through a puzzle
    /// announcement it asserts, the child of a settlement coin (CHIP-0057
    /// Appendix A, the cut-through rule). The
    /// settlement child's parent is outside the group.
    fn settlement_block(height: u32) -> (GroupedBlock, [u8; 32], [u8; 32]) {
        let input = [0xA0u8; 32];
        let settlement = [0x5Eu8; 32]; // the settlement coin, not a group coin
        let own_child = [0xA1u8; 32];
        let settlement_child = [0x5Fu8; 32];
        let mut g = group(0, tweak_for(21), &[input]);
        g.outputs = vec![output(own_child, input), output(settlement_child, settlement)];
        let block = GroupedBlock {
            height,
            header_hash: [height as u8; 32].into(),
            groups: vec![g],
            outputs: vec![output(own_child, input), output(settlement_child, settlement)],
            ..Default::default()
        };
        (block, own_child, settlement_child)
    }

    #[test]
    fn test_utxo_aware_keeps_group_whose_settlement_child_is_unspent() {
        let mut index = TweakIndex::open_in_memory().unwrap();
        let (mut block, own_child, settlement_child) = settlement_block(30);
        // A second group whose only output the full node does not know: kept.
        let unknown_child = [0xB1u8; 32];
        let mut g = group(1, tweak_for(22), &[[0xB0u8; 32]]);
        g.outputs = vec![output(unknown_child, [0xB0u8; 32])];
        block.groups.push(g);
        block.outputs.push(output(unknown_child, [0xB0u8; 32]));
        index.store_block(&block).unwrap();

        let reader = mock_chia_reader(&[(own_child, 40), (settlement_child, 0)]);
        let (tweaks, outputs) = index.get_block_tweaks_utxo_aware(30, &reader).unwrap().unwrap();
        assert_eq!(
            tweaks,
            vec![tweak_for(21).to_bytes().to_vec(), tweak_for(22).to_bytes().to_vec()],
            "kept: the settlement child is unspent; the unknown output counts as unspent"
        );
        assert_eq!(outputs.len(), 3, "the output list is not filtered");
    }

    #[test]
    fn test_utxo_aware_drops_group_once_settlement_child_spent() {
        let mut index = TweakIndex::open_in_memory().unwrap();
        let (mut block, own_child, settlement_child) = settlement_block(31);
        // A group that created no coin: dropped whatever the node says.
        block.groups.push(group(1, tweak_for(23), &[[0xC0u8; 32]]));
        index.store_block(&block).unwrap();

        let count = |coins: &[([u8; 32], u32)]| {
            index.get_block_tweaks_utxo_aware(31, &mock_chia_reader(coins)).unwrap().unwrap().0
        };
        assert_eq!(count(&[(own_child, 40), (settlement_child, 0)]), vec![tweak_for(21).to_bytes().to_vec()]);
        assert!(count(&[(own_child, 40), (settlement_child, 41)]).is_empty());
    }

    #[test]
    fn test_damaged_output_ids_blob_is_an_error_not_a_dropped_output() {
        // One group with two outputs: the first spent, the second unspent.
        let mut index = TweakIndex::open_in_memory().unwrap();
        let input = [0xA0u8; 32];
        let spent = [0xA1u8; 32];
        let unspent = [0xA2u8; 32];
        index.store_block(&with_children_as_outputs(GroupedBlock {
            height: 50,
            header_hash: [50u8; 32].into(),
            groups: vec![group(0, tweak_for(30), &[input])],
            outputs: vec![output(spent, input), output(unspent, input)],
            ..Default::default()
        })).unwrap();
        let reader = mock_chia_reader(&[(spent, 60), (unspent, 0)]);
        assert_eq!(index.get_block_tweaks_utxo_aware(50, &reader).unwrap().unwrap().0.len(), 1);

        // Damage the stored blob: the unspent output's ID is cut to 16 bytes.
        let damaged: Vec<u8> = spent.iter().chain(&unspent[..16]).copied().collect();
        index.conn.execute(
            "UPDATE block_tweaks SET output_coin_ids = ?1 WHERE height = 50",
            [damaged],
        ).unwrap();
        let err = match index.get_block_tweaks_utxo_aware(50, &reader) {
            Ok(data) => panic!(
                "a damaged output-ID blob must be an error, got {} tweak points",
                data.unwrap().0.len()
            ),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("height 50") && err.contains("group 0") && err.contains("48 bytes"),
            "the error names the row: {err}"
        );
    }

    #[test]
    fn test_damaged_output_row_is_an_error_not_a_panic() {
        let mut index = TweakIndex::open_in_memory().unwrap();
        index.store_block(&make_test_block(60)).unwrap();
        for (column, len) in [("puzzle_hash", 2), ("coin_id", 31), ("parent_coin_id", 33)] {
            let mut index = TweakIndex::open_in_memory().unwrap();
            index.store_block(&make_test_block(60)).unwrap();
            index.conn.execute(
                &format!("UPDATE block_outputs SET {column} = ?1 WHERE height = 60"),
                [vec![0u8; len]],
            ).unwrap();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                index.get_block_tweaks(60).map_err(|e| e.to_string())
            }));
            let err = match result {
                Err(_) => panic!("a damaged {column} must not panic"),
                Ok(Ok(_)) => panic!("a damaged {column} must be an error"),
                Ok(Err(e)) => e,
            };
            assert!(
                err.contains("height 60") && err.contains(column) && err.contains(&format!("{len} bytes")),
                "the error names the row: {err}"
            );
        }
        // An undamaged block still reads.
        assert_eq!(index.get_block_tweaks(60).unwrap().unwrap().1.len(), 1);
    }

    #[test]
    fn test_damaged_coin_id_is_an_error_and_pruning_keeps_the_block() {
        let damage = |index: &TweakIndex, height: u32| {
            index.conn.execute(
                "UPDATE block_outputs SET coin_id = ?1 WHERE height = ?2",
                rusqlite::params![vec![0xEEu8; 31], height],
            ).unwrap();
        };
        let mut index = TweakIndex::open_in_memory().unwrap();
        index.store_block(&make_test_block(70)).unwrap();
        damage(&index, 70);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            index.get_block_coin_ids(70).map_err(|e| e.to_string())
        }));
        let err = match result {
            Err(_) => panic!("a damaged coin_id must not panic"),
            Ok(Ok(ids)) => panic!("a damaged coin_id must be an error, got {} IDs", ids.len()),
            Ok(Err(e)) => e,
        };
        assert!(
            err.contains("height 70") && err.contains("row ") && err.contains("coin_id is 31 bytes"),
            "the error names the height and the row: {err}"
        );

        // Pruning keeps the damaged block and goes on with the others: block
        // 71's only output is spent, so it is pruned.
        let mut index = TweakIndex::open_in_memory().unwrap();
        index.store_block(&make_test_block(70)).unwrap();
        let mut spent_block = make_test_block(71);
        spent_block.outputs[0].coin_id = [0x71u8; 32].into();
        index.store_block(&spent_block).unwrap();
        damage(&index, 70);
        let reader = mock_chia_reader(&[([0x71u8; 32], 80)]);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::pruning::prune_spent_blocks(&mut index, &reader).map_err(|e| e.to_string())
        }));
        match result {
            Err(_) => panic!("pruning must not panic on a damaged coin_id"),
            Ok(Err(e)) => panic!("pruning must skip the damaged block, not fail: {e}"),
            Ok(Ok(pruned)) => assert_eq!(pruned, 1),
        }
        assert_eq!(index.get_indexed_heights().unwrap(), vec![70], "the damaged block is kept");
    }

    // --- Schema version ---

    /// The tables an index built before the wrapper list holds (schema 0).
    const SCHEMA_0_DDL: &str = "
        CREATE TABLE indexed_blocks (
            height INTEGER PRIMARY KEY,
            block_hash BLOB NOT NULL,
            num_groups INTEGER NOT NULL,
            timestamp INTEGER
        );
        CREATE TABLE block_tweaks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            height INTEGER NOT NULL,
            group_index INTEGER NOT NULL,
            tweak_point BLOB NOT NULL,
            coin_ids BLOB NOT NULL,
            FOREIGN KEY (height) REFERENCES indexed_blocks(height)
        );
        CREATE TABLE block_outputs (
            height INTEGER NOT NULL,
            puzzle_hash BLOB NOT NULL,
            coin_id BLOB NOT NULL,
            amount INTEGER NOT NULL,
            parent_coin_id BLOB NOT NULL,
            PRIMARY KEY (height, coin_id)
        );
        CREATE TABLE sync_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO sync_state (key, value) VALUES ('last_indexed_height', '0');
        CREATE TABLE block_filters (
            height INTEGER PRIMARY KEY,
            header_hash BLOB NOT NULL,
            filter_data BLOB NOT NULL
        );
    ";

    fn user_version(conn: &Connection) -> i32 {
        conn.query_row("PRAGMA user_version", [], |row| row.get(0)).unwrap()
    }

    fn has_column(conn: &Connection, table: &str, column: &str) -> bool {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})")).unwrap();
        let names: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        names.iter().any(|n| n == column)
    }

    fn has_table(conn: &Connection, table: &str) -> bool {
        conn.query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name=?",
            [table],
            |row| row.get(0),
        )
        .unwrap()
    }

    #[test]
    fn test_schema_zero_index_with_blocks_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA_0_DDL).unwrap();
            conn.execute(
                "INSERT INTO indexed_blocks (height, block_hash, num_groups, timestamp) VALUES (100, x'01', 0, 0)",
                [],
            )
            .unwrap();
        }
        let before = std::fs::read(&path).unwrap();

        let err = match TweakIndex::open(&path) {
            Ok(_) => panic!("a populated schema-0 index must be refused"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("delete") && err.contains("reindex"), "{err}");

        // Nothing in the file changed: no table, no column, no version, no WAL.
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let conn = Connection::open(&path).unwrap();
        let rows: u32 = conn.query_row("SELECT COUNT(*) FROM indexed_blocks", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 1);
        assert_eq!(user_version(&conn), 0);
        assert!(!has_table(&conn, "block_wrappers"));
        assert!(!has_column(&conn, "block_tweaks", "output_coin_ids"));
    }

    #[test]
    fn test_empty_schema_zero_index_is_upgraded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA_0_DDL).unwrap();
        }

        let mut index = TweakIndex::open(&path).unwrap();
        assert_eq!(user_version(&index.conn), 1);
        assert!(has_column(&index.conn, "block_tweaks", "output_coin_ids"));
        assert!(has_table(&index.conn, "block_wrappers"));

        // The upgraded index stores and serves a block with groups and wrappers.
        let (mut block, _, _) = settlement_block(9);
        block.wrappers = vec![Wrapper::cat([0x5a; 32])];
        index.store_block(&block).unwrap();
        assert_eq!(index.get_block_wrappers(9).unwrap(), vec![Wrapper::cat([0x5a; 32])]);
        assert_eq!(index.get_block_tweaks(9).unwrap().unwrap().0.len(), 1);
    }

    #[test]
    fn test_fresh_index_has_schema_version_1_and_reopens() {
        assert_eq!(user_version(&TweakIndex::open_in_memory().unwrap().conn), 1);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        {
            let mut index = TweakIndex::open(&path).unwrap();
            assert_eq!(user_version(&index.conn), 1);
            assert!(has_column(&index.conn, "block_tweaks", "output_coin_ids"));
            index.store_block(&make_test_block(100)).unwrap();
        }
        let index = TweakIndex::open(&path).unwrap();
        assert_eq!(user_version(&index.conn), 1);
        assert_eq!(index.get_last_indexed_height().unwrap(), 100);
    }

    #[test]
    fn test_newer_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA user_version = 2;").unwrap();
        }
        let err = match TweakIndex::open(&path) {
            Ok(_) => panic!("a newer schema must be refused"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("schema 2") && err.contains("newer"), "{err}");
    }

    // --- Wrapper lists ---

    #[test]
    fn test_block_wrappers_round_trip_in_order() {
        let mut index = TweakIndex::open_in_memory().unwrap();
        let list = vec![
            Wrapper::cat([0x01; 32]),
            Wrapper::revocable([0x01; 32], [0x02; 32]),
            Wrapper::cat([0x03; 32]),
        ];
        let mut block = make_test_block(100);
        block.wrappers = list.clone();
        index.store_block(&block).unwrap();
        index.store_block(&make_test_block(101)).unwrap();

        assert_eq!(index.get_block_wrappers(100).unwrap(), list);
        assert!(index.get_block_wrappers(101).unwrap().is_empty(), "XCH-only block");
        assert!(index.get_block_wrappers(999).unwrap().is_empty(), "not indexed");

        // Storing a height again replaces its list.
        block.wrappers = vec![Wrapper::cat([0x09; 32])];
        index.store_block(&block).unwrap();
        assert_eq!(index.get_block_wrappers(100).unwrap(), vec![Wrapper::cat([0x09; 32])]);
    }

    fn wrapper_rows(index: &TweakIndex, height: u32) -> u32 {
        index
            .conn
            .query_row("SELECT COUNT(*) FROM block_wrappers WHERE height=?", [height], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn test_delete_and_rollback_remove_wrappers() {
        let mut index = TweakIndex::open_in_memory().unwrap();
        for height in 100..=102 {
            let mut block = make_test_block(height);
            block.wrappers = vec![Wrapper::cat([height as u8; 32]), Wrapper::revocable([height as u8; 32], [0xEE; 32])];
            index.store_block(&block).unwrap();
        }

        index.delete_block(100).unwrap();
        assert_eq!(wrapper_rows(&index, 100), 0);
        assert_eq!(index.get_block_wrappers(101).unwrap().len(), 2);

        index.rollback_above(101).unwrap();
        assert_eq!(wrapper_rows(&index, 102), 0);
        assert_eq!(
            index.get_block_wrappers(101).unwrap(),
            vec![Wrapper::cat([101; 32]), Wrapper::revocable([101; 32], [0xEE; 32])]
        );
    }

    // --- Filters over CAT outputs ---

    #[test]
    fn test_gcs_filter_of_cat_output_matches_wrapped_not_bare() {
        // A filter is built over the coins' own puzzle hashes. A CAT payment's
        // coin has puzzle hash wrap(W, p), so a client must test the wrapped
        // candidate: the bare one-time puzzle hash p is not in the filter.
        let header_hash = [0x42u8; 32];
        let bare = [0x77u8; 32];
        let wrapped = Wrapper::cat([0x5a; 32]).wrap(&bare);
        let revocable = Wrapper::revocable([0x5a; 32], [0x6b; 32]).wrap(&bare);
        let filter = build_gcs_filter(&header_hash, &[wrapped, [0x01; 32]]);

        assert!(check_gcs_filter(&filter, &header_hash, &[wrapped]));
        assert!(!check_gcs_filter(&filter, &header_hash, &[bare]));
        assert!(!check_gcs_filter(&filter, &header_hash, &[revocable]));
        assert!(check_gcs_filter(&filter, &header_hash, &[bare, wrapped]));
    }
}
