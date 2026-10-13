//! SQLite-backed coin store for detected silent payment coins.
//!
//! Persists detected coins and sync state to a local database,
//! providing crash-safe persistence and resumable scanning.
//!
//! The store holds no secret keys. For each coin it keeps the combined tweak
//! `(t_k + label_scalar) mod r` found by the scanner; a signer that holds the
//! spend secret key turns it into the one-time key with
//! [`crate::scanner::derive_onetime_sk_from_tweak`].
//!
//! `puzzle_hash` is the BARE one-time puzzle hash: the standard puzzle of the
//! one-time key, the hash the key derivation checks. Each coin also records
//! its asset: an XCH coin has none (`asset_id` and `hidden_puzzle_hash` are
//! NULL); a CAT coin has its asset ID and, for a revocable CAT, the hidden
//! puzzle hash of its revocation layer. A CAT coin's own puzzle hash is
//! `sp_common::wrap(wrapper, puzzle_hash)`. Amounts of different assets are
//! never added together: [`CoinStore::get_balance`] reports XCH only and
//! [`CoinStore::get_balance_by_asset`] reports one balance per asset.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};
use sp_common::Wrapper;

/// The coin database schema this client reads and writes, kept in
/// `PRAGMA user_version`.
///
/// 0: written before CAT support (no `asset_id`, `hidden_puzzle_hash`).
/// 1: each coin records its asset. [`CoinStore::open`] upgrades 0 to 1 in
/// place and refuses anything newer.
const SCHEMA_VERSION: i32 = 1;

/// A detected coin record retrieved from the database.
#[derive(Debug, Clone)]
pub struct DetectedCoinRecord {
    pub coin_id: [u8; 32],
    pub puzzle_hash: [u8; 32],
    pub amount: u64,
    /// Combined tweak `(t_k + label_scalar) mod r`, 32 bytes big-endian.
    /// Not a secret key: spending also needs the spend secret key.
    pub tweak: [u8; 32],
    /// Output index k within the spend group.
    pub k: u32,
    pub block_height: u32,
    pub detected_at: i64,
    pub spent_height: Option<u32>,
    pub label: Option<u32>,
    /// The asset of the coin: `None` for XCH, `Some(W)` for a CAT. The coin's
    /// own puzzle hash is `sp_common::wrap(wrapper.as_ref(), &puzzle_hash)`.
    pub wrapper: Option<Wrapper>,
}

/// The balance of one asset: `asset_id` is `None` for XCH.
///
/// Amounts are summed as `u128`, so many large CAT amounts cannot overflow.
/// A revocable and a plain CAT with one asset ID share one balance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetBalance {
    pub asset_id: Option<[u8; 32]>,
    pub unspent: u128,
    pub spent: u128,
}

/// A 32-byte column value of the coin `coin_id`, or an error naming the coin.
fn blob32(value: Vec<u8>, column: &str, coin_id: &[u8]) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    value.as_slice().try_into().map_err(|_| {
        format!(
            "coin database: {column} of coin {} is {} bytes, not 32",
            hex::encode(coin_id),
            value.len()
        )
        .into()
    })
}

/// The wrapper stored in the `asset_id` and `hidden_puzzle_hash` columns of
/// the coin `coin_id`.
fn wrapper_from_columns(
    asset_id: Option<Vec<u8>>,
    hidden_puzzle_hash: Option<Vec<u8>>,
    coin_id: &[u8],
) -> Result<Option<Wrapper>, Box<dyn std::error::Error>> {
    match (asset_id, hidden_puzzle_hash) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(format!(
            "coin database: coin {} has a hidden puzzle hash but no asset ID",
            hex::encode(coin_id)
        )
        .into()),
        (Some(a), None) => Ok(Some(Wrapper::cat(blob32(a, "asset_id", coin_id)?))),
        (Some(a), Some(h)) => Ok(Some(Wrapper::revocable(
            blob32(a, "asset_id", coin_id)?,
            blob32(h, "hidden_puzzle_hash", coin_id)?,
        ))),
    }
}

/// SQLite-backed store for detected silent payment coins and sync state.
pub struct CoinStore {
    conn: Connection,
}

impl CoinStore {
    /// Open or create a coin store database at the given path.
    ///
    /// Refuses, before writing anything, a schema newer than
    /// [`SCHEMA_VERSION`] and a `detected_coins` table this client cannot use
    /// (see [`Self::check_schema`]). Then creates the `detected_coins` and
    /// `sync_state` tables if they don't exist and upgrades a database
    /// written before CAT support (see [`Self::migrate`]). The journal mode
    /// is switched to WAL (for concurrent read performance) last, so a
    /// refused file is left exactly as it was.
    pub fn open(path: &std::path::Path) -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.check_version_not_newer()?;
        store.check_schema()?;
        store.create_tables()?;
        store.migrate()?;
        store
            .conn
            .execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
        Ok(store)
    }

    /// Refuse a database written by a newer client. Reads only.
    fn check_version_not_newer(&self) -> Result<(), Box<dyn std::error::Error>> {
        let version: i32 = self.conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(format!(
                "coin database schema {version} is newer than this client supports ({SCHEMA_VERSION})"
            )
            .into());
        }
        Ok(())
    }

    fn create_tables(&self) -> Result<(), Box<dyn std::error::Error>> {
        self.conn.execute_batch("
            CREATE TABLE IF NOT EXISTS detected_coins (
                coin_id BLOB PRIMARY KEY,
                puzzle_hash BLOB NOT NULL,
                amount INTEGER NOT NULL,
                tweak BLOB NOT NULL,
                k INTEGER NOT NULL,
                block_height INTEGER NOT NULL,
                parent_coin_id BLOB NOT NULL,
                detected_at INTEGER NOT NULL,
                spent_height INTEGER DEFAULT NULL,
                label INTEGER DEFAULT NULL,
                asset_id BLOB DEFAULT NULL,
                hidden_puzzle_hash BLOB DEFAULT NULL
            );
            CREATE TABLE IF NOT EXISTS sync_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            INSERT OR IGNORE INTO sync_state (key, value) VALUES ('last_scanned_height', '0');
        ")?;
        Ok(())
    }

    /// Refuse a `detected_coins` table this client cannot use. Reads only;
    /// runs before the tables are created, so a missing table (a new
    /// database) passes.
    ///
    /// Earlier versions stored a one-time SECRET key per coin (`onetime_sk`).
    /// There is no migration: such a database is rejected so that it is
    /// deleted and the chain rescanned, rather than silently mixed with the
    /// current tweak-only rows. A table that has no `onetime_sk` but lacks
    /// the `tweak` or `k` column was not written by any version of this
    /// client and is refused as such.
    fn check_schema(&self) -> Result<(), Box<dyn std::error::Error>> {
        let columns: Vec<String> = self.conn
            .prepare("PRAGMA table_info(detected_coins)")?
            .query_map([], |row| { let name: String = row.get(1)?; Ok(name) })?
            .collect::<Result<_, _>>()?;
        if columns.is_empty() {
            return Ok(());
        }

        let has = |name: &str| columns.iter().any(|n| n == name);
        if has("onetime_sk") {
            return Err(
                "coin database uses an old schema (it stores one-time secret keys); \
                 delete it and rescan"
                    .into(),
            );
        }
        if !has("tweak") || !has("k") {
            return Err(format!(
                "coin database is not one this client can use: its detected_coins table \
                 lacks the tweak or k column (columns: {})",
                columns.join(", ")
            )
            .into());
        }
        Ok(())
    }

    /// Bring the database to [`SCHEMA_VERSION`]. Runs after
    /// [`Self::check_version_not_newer`] and [`Self::check_schema`], so a
    /// newer or secret-key database never gets here; the version check is
    /// repeated for callers that call this directly.
    ///
    /// A database at version 0 without the asset columns was written before
    /// CAT support: in one transaction the two columns are added (every
    /// existing row stays an XCH coin) and `last_scanned_height` is reset to
    /// 0, so the chain is rescanned once with the served wrapper lists and CAT
    /// payments in blocks the server still holds are found. The sync refuses
    /// a server that sends no wrapper lists before recording any progress, so
    /// the reset cannot be used up against such a server. Inserts are
    /// `INSERT OR IGNORE`, so the rescan does not duplicate a coin. A version-0
    /// database that already has the columns only has its version set.
    ///
    /// Returns whether the rescan reset was made.
    fn migrate(&self) -> Result<bool, Box<dyn std::error::Error>> {
        let version: i32 = self.conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(format!(
                "coin database schema {version} is newer than this client supports ({SCHEMA_VERSION})"
            )
            .into());
        }
        if version == SCHEMA_VERSION {
            return Ok(false);
        }

        let has_asset_id = self.conn
            .prepare("PRAGMA table_info(detected_coins)")?
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(|r| r.ok())
            .any(|name| name == "asset_id");

        let tx = self.conn.unchecked_transaction()?;
        if !has_asset_id {
            tx.execute_batch("
                ALTER TABLE detected_coins ADD COLUMN asset_id BLOB DEFAULT NULL;
                ALTER TABLE detected_coins ADD COLUMN hidden_puzzle_hash BLOB DEFAULT NULL;
                UPDATE sync_state SET value='0' WHERE key='last_scanned_height';
            ")?;
        }
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
        tx.commit()?;

        if !has_asset_id {
            tracing::warn!(
                "coin database upgraded to schema {}: each coin now records its asset; \
                 the chain is rescanned once from height 0 so that CAT payments in \
                 blocks the server still holds are found (this needs a service that \
                 sends wrapper lists)",
                SCHEMA_VERSION
            );
        }
        Ok(!has_asset_id)
    }

    /// Store a detected coin. Duplicate coin_ids are silently ignored (INSERT OR IGNORE).
    ///
    /// `tweak` is the combined tweak `(t_k + label_scalar) mod r` reported by
    /// the scanner, and `k` the output index. No secret key is stored.
    /// `puzzle_hash` is the bare one-time puzzle hash and `wrapper` the
    /// coin's asset (`None` for XCH).
    #[allow(clippy::too_many_arguments)]
    pub fn store_detected_coin(
        &self,
        coin_id: &[u8; 32],
        puzzle_hash: &[u8; 32],
        amount: u64,
        tweak: &[u8; 32],
        k: u32,
        block_height: u32,
        parent_coin_id: &[u8; 32],
        label: Option<u32>,
        wrapper: Option<&Wrapper>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs() as i64;
        let asset_id = wrapper.map(|w| w.asset_id.to_vec());
        let hidden_puzzle_hash = wrapper.and_then(|w| w.hidden_puzzle_hash).map(|h| h.to_vec());
        self.conn.execute(
            "INSERT OR IGNORE INTO detected_coins (coin_id, puzzle_hash, amount, tweak, k, block_height, parent_coin_id, detected_at, label, asset_id, hidden_puzzle_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                coin_id.as_slice(),
                puzzle_hash.as_slice(),
                amount as i64,
                tweak.as_slice(),
                k,
                block_height,
                parent_coin_id.as_slice(),
                now,
                label,
                asset_id,
                hidden_puzzle_hash,
            ],
        )?;
        Ok(())
    }

    /// Mark a coin as spent at the given block height.
    pub fn mark_coin_spent(&self, coin_id: &[u8; 32], spent_height: u32) -> Result<(), Box<dyn std::error::Error>> {
        self.conn.execute(
            "UPDATE detected_coins SET spent_height=?1 WHERE coin_id=?2 AND spent_height IS NULL",
            params![spent_height, coin_id.as_slice()],
        )?;
        Ok(())
    }

    /// Get the XCH balance as (unspent_total, spent_total) in mojos.
    ///
    /// CAT coins are not counted: see [`Self::get_balance_by_asset`].
    pub fn get_balance(&self) -> Result<(u64, u64), Box<dyn std::error::Error>> {
        let unspent: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(amount), 0) FROM detected_coins WHERE asset_id IS NULL AND spent_height IS NULL",
            [], |row| row.get(0),
        )?;
        let spent: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(amount), 0) FROM detected_coins WHERE asset_id IS NULL AND spent_height IS NOT NULL",
            [], |row| row.get(0),
        )?;
        Ok((unspent as u64, spent as u64))
    }

    /// One balance per asset: XCH first (always present, possibly zero), then
    /// each CAT asset ID in byte order.
    ///
    /// Sums in Rust as `u128`, not with SQL `SUM`, so that large CAT amounts
    /// cannot overflow SQLite's 64-bit integers. A revocable and a plain CAT
    /// with one asset ID share one balance.
    pub fn get_balance_by_asset(&self) -> Result<Vec<AssetBalance>, Box<dyn std::error::Error>> {
        let mut stmt = self.conn.prepare(
            "SELECT coin_id, asset_id, amount, spent_height FROM detected_coins"
        )?;
        let rows = stmt.query_map([], |row| {
            let coin_id: Vec<u8> = row.get(0)?;
            let asset_id: Option<Vec<u8>> = row.get(1)?;
            let amount: i64 = row.get(2)?;
            let spent_height: Option<u32> = row.get(3)?;
            Ok((coin_id, asset_id, amount, spent_height))
        })?;

        let mut totals: BTreeMap<Option<[u8; 32]>, (u128, u128)> = BTreeMap::new();
        totals.insert(None, (0, 0));
        for row in rows {
            let (coin_id, asset_id, amount, spent_height) = row?;
            let asset_id = match asset_id {
                Some(a) => Some(blob32(a, "asset_id", &coin_id)?),
                None => None,
            };
            // Amounts are stored as the i64 with the same bits as the u64.
            let amount = amount as u64 as u128;
            let entry = totals.entry(asset_id).or_insert((0, 0));
            if spent_height.is_some() {
                entry.1 += amount;
            } else {
                entry.0 += amount;
            }
        }
        // BTreeMap order: None (XCH) first, then asset IDs in byte order.
        Ok(totals
            .into_iter()
            .map(|(asset_id, (unspent, spent))| AssetBalance { asset_id, unspent, spent })
            .collect())
    }

    /// Get coin IDs of all unspent detected coins.
    pub fn get_unspent_coin_ids(&self) -> Result<Vec<[u8; 32]>, Box<dyn std::error::Error>> {
        let mut stmt = self.conn.prepare(
            "SELECT coin_id FROM detected_coins WHERE spent_height IS NULL"
        )?;
        let rows = stmt.query_map([], |row| {
            let id: Vec<u8> = row.get(0)?;
            Ok(id)
        })?;
        let mut ids = Vec::new();
        for row in rows {
            let id_vec = row?;
            let id: [u8; 32] = id_vec.as_slice().try_into()?;
            ids.push(id);
        }
        Ok(ids)
    }

    /// Update the last scanned block height.
    pub fn update_last_scanned_height(&self, height: u32) -> Result<(), Box<dyn std::error::Error>> {
        self.conn.execute(
            "UPDATE sync_state SET value=?1 WHERE key='last_scanned_height'",
            params![height.to_string()],
        )?;
        Ok(())
    }

    /// Get the last scanned block height. Returns 0 for a fresh database.
    pub fn get_last_scanned_height(&self) -> Result<u32, Box<dyn std::error::Error>> {
        let height: String = self.conn.query_row(
            "SELECT value FROM sync_state WHERE key='last_scanned_height'",
            [],
            |row| row.get(0),
        )?;
        Ok(height.parse::<u32>()?)
    }

    /// List all detected coins ordered by block height.
    pub fn list_detected_coins(&self) -> Result<Vec<DetectedCoinRecord>, Box<dyn std::error::Error>> {
        let mut stmt = self.conn.prepare(
            "SELECT coin_id, puzzle_hash, amount, block_height, detected_at, spent_height, label, tweak, k, asset_id, hidden_puzzle_hash FROM detected_coins ORDER BY block_height"
        )?;
        type Row = (
            Vec<u8>, Vec<u8>, i64, u32, i64, Option<u32>, Option<u32>, Vec<u8>, u32,
            Option<Vec<u8>>, Option<Vec<u8>>,
        );
        let rows = stmt.query_map([], |row| -> rusqlite::Result<Row> {
            Ok((
                row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?,
                row.get(6)?, row.get(7)?, row.get(8)?, row.get(9)?, row.get(10)?,
            ))
        })?;
        let mut coins = Vec::new();
        for row in rows {
            let (
                coin_id, puzzle_hash, amount, block_height, detected_at, spent_height, label,
                tweak, k, asset_id, hidden_puzzle_hash,
            ) = row?;
            let wrapper = wrapper_from_columns(asset_id, hidden_puzzle_hash, &coin_id)?;
            coins.push(DetectedCoinRecord {
                puzzle_hash: blob32(puzzle_hash, "puzzle_hash", &coin_id)?,
                amount: amount as u64,
                tweak: blob32(tweak, "tweak", &coin_id)?,
                k,
                block_height,
                detected_at,
                spent_height,
                label,
                wrapper,
                coin_id: blob32(coin_id.clone(), "coin_id", &coin_id)?,
            });
        }
        Ok(coins)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_open_creates_tables() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        assert_eq!(store.get_last_scanned_height().unwrap(), 0);
    }

    #[test]
    fn test_store_and_list() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();

        let coin_id = [1u8; 32];
        let puzzle_hash = [2u8; 32];
        let tweak = [3u8; 32];
        let parent_coin_id = [4u8; 32];
        let amount = 1000u64;
        let block_height = 100u32;

        store
            .store_detected_coin(&coin_id, &puzzle_hash, amount, &tweak, 0, block_height, &parent_coin_id, None, None)
            .unwrap();

        let coins = store.list_detected_coins().unwrap();
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[0].coin_id, coin_id);
        assert_eq!(coins[0].puzzle_hash, puzzle_hash);
        assert_eq!(coins[0].amount, amount);
        assert_eq!(coins[0].block_height, block_height);
        assert!(coins[0].detected_at > 0);
        assert_eq!(coins[0].tweak, tweak);
        assert_eq!(coins[0].k, 0);
    }

    #[test]
    fn test_store_keeps_tweak_and_k() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();

        store
            .store_detected_coin(&[1u8; 32], &[2u8; 32], 10, &[0xabu8; 32], 7, 100, &[4u8; 32], Some(0), None)
            .unwrap();

        let coins = store.list_detected_coins().unwrap();
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[0].tweak, [0xabu8; 32]);
        assert_eq!(coins[0].k, 7);
        assert_eq!(coins[0].label, Some(0));
    }

    #[test]
    fn test_schema_has_no_secret_key_column() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        let columns: Vec<String> = store.conn
            .prepare("PRAGMA table_info(detected_coins)").unwrap()
            .query_map([], |row| row.get::<_, String>(1)).unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            columns,
            [
                "coin_id", "puzzle_hash", "amount", "tweak", "k", "block_height",
                "parent_coin_id", "detected_at", "spent_height", "label",
                "asset_id", "hidden_puzzle_hash",
            ]
        );
        assert!(
            !columns.iter().any(|c| c.contains("sk") || c.contains("secret")),
            "no column may hold a secret key: {columns:?}"
        );
    }

    #[test]
    fn test_open_rejects_old_schema_with_secret_keys() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let conn = Connection::open(tmp.path()).unwrap();
            conn.execute_batch("
                CREATE TABLE detected_coins (
                    coin_id BLOB PRIMARY KEY,
                    puzzle_hash BLOB NOT NULL,
                    amount INTEGER NOT NULL,
                    onetime_sk BLOB NOT NULL,
                    block_height INTEGER NOT NULL,
                    parent_coin_id BLOB NOT NULL,
                    detected_at INTEGER NOT NULL,
                    spent_height INTEGER DEFAULT NULL,
                    label INTEGER DEFAULT NULL
                );
            ").unwrap();
        }
        let err = match CoinStore::open(tmp.path()) {
            Ok(_) => panic!("old-schema database must be rejected"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("old schema"), "unexpected error: {err}");
    }

    /// The `detected_coins` DDL before this phase (commit 301365c): no asset
    /// columns, no `user_version`.
    const PRE_PHASE_DDL: &str = "
        CREATE TABLE IF NOT EXISTS detected_coins (
            coin_id BLOB PRIMARY KEY,
            puzzle_hash BLOB NOT NULL,
            amount INTEGER NOT NULL,
            tweak BLOB NOT NULL,
            k INTEGER NOT NULL,
            block_height INTEGER NOT NULL,
            parent_coin_id BLOB NOT NULL,
            detected_at INTEGER NOT NULL,
            spent_height INTEGER DEFAULT NULL,
            label INTEGER DEFAULT NULL
        );
        CREATE TABLE IF NOT EXISTS sync_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        INSERT OR IGNORE INTO sync_state (key, value) VALUES ('last_scanned_height', '0');
    ";

    /// A wallet database written by the pre-phase client: one XCH coin,
    /// scanned up to height 500.
    fn pre_phase_database() -> tempfile::NamedTempFile {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let conn = Connection::open(tmp.path()).unwrap();
        conn.execute_batch(PRE_PHASE_DDL).unwrap();
        conn.execute(
            "INSERT INTO detected_coins (coin_id, puzzle_hash, amount, tweak, k, block_height, parent_coin_id, detected_at, label) VALUES (?1, ?2, 1234, ?3, 0, 400, ?4, 1, NULL)",
            params![[1u8; 32].as_slice(), [2u8; 32].as_slice(), [3u8; 32].as_slice(), [4u8; 32].as_slice()],
        ).unwrap();
        conn.execute("UPDATE sync_state SET value='500' WHERE key='last_scanned_height'", []).unwrap();
        tmp
    }

    fn user_version(store: &CoinStore) -> i32 {
        store.conn.query_row("PRAGMA user_version", [], |row| row.get(0)).unwrap()
    }

    fn column_names(store: &CoinStore) -> Vec<String> {
        store.conn
            .prepare("PRAGMA table_info(detected_coins)").unwrap()
            .query_map([], |row| row.get::<_, String>(1)).unwrap()
            .map(|r| r.unwrap())
            .collect()
    }

    #[test]
    fn test_migration_adds_asset_columns_and_resets_height() {
        let tmp = pre_phase_database();
        let store = CoinStore::open(tmp.path()).unwrap();

        let columns = column_names(&store);
        assert!(columns.iter().any(|c| c == "asset_id"), "asset_id added: {columns:?}");
        assert!(columns.iter().any(|c| c == "hidden_puzzle_hash"), "hidden_puzzle_hash added: {columns:?}");
        assert_eq!(user_version(&store), 1);
        assert_eq!(
            store.get_last_scanned_height().unwrap(),
            0,
            "the chain is rescanned once so CAT payments in scanned blocks are found"
        );

        let coins = store.list_detected_coins().unwrap();
        assert_eq!(coins.len(), 1, "existing rows are kept");
        assert_eq!(coins[0].coin_id, [1u8; 32]);
        assert_eq!(coins[0].amount, 1234);
        assert_eq!(coins[0].wrapper, None, "existing rows are XCH");
        assert_eq!(store.get_balance().unwrap(), (1234, 0));
    }

    #[test]
    fn test_reopen_after_migration_keeps_height() {
        let tmp = pre_phase_database();
        {
            let store = CoinStore::open(tmp.path()).unwrap();
            assert_eq!(store.get_last_scanned_height().unwrap(), 0);
            store.update_last_scanned_height(700).unwrap();
        }
        let store = CoinStore::open(tmp.path()).unwrap();
        assert_eq!(user_version(&store), 1);
        assert_eq!(store.get_last_scanned_height().unwrap(), 700, "the reset happens once");
    }

    #[test]
    fn test_fresh_store_has_schema_version_1() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        assert_eq!(user_version(&store), 1);
        assert_eq!(store.get_last_scanned_height().unwrap(), 0);
        store.update_last_scanned_height(42).unwrap();
        drop(store);
        let store = CoinStore::open(tmp.path()).unwrap();
        assert_eq!(store.get_last_scanned_height().unwrap(), 42, "a fresh store is never reset");
    }

    #[test]
    fn test_migrate_resets_only_a_database_without_asset_columns() {
        // Fresh DDL (columns present, user_version 0): version set, no reset.
        let fresh = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore { conn: Connection::open(fresh.path()).unwrap() };
        store.create_tables().unwrap();
        store.update_last_scanned_height(300).unwrap();
        assert!(!store.migrate().unwrap(), "a database with the columns is not rescanned");
        assert_eq!(store.get_last_scanned_height().unwrap(), 300);
        assert_eq!(user_version(&store), 1);
        assert!(!store.migrate().unwrap(), "a second call does nothing");

        // Pre-phase DDL: columns added and the height reset, once.
        let old = pre_phase_database();
        let store = CoinStore { conn: Connection::open(old.path()).unwrap() };
        assert!(store.migrate().unwrap());
        assert_eq!(store.get_last_scanned_height().unwrap(), 0);
        assert!(!store.migrate().unwrap());
    }

    #[test]
    fn test_newer_coin_store_schema_is_refused() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let store = CoinStore::open(tmp.path()).unwrap();
            store.conn.execute_batch("PRAGMA user_version = 2;").unwrap();
        }
        let err = match CoinStore::open(tmp.path()) {
            Ok(_) => panic!("a coin database with a newer schema must be refused"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("schema 2") && err.contains("newer"), "unexpected error: {err}");
    }

    /// Open `path` with [`CoinStore::open`], expecting a refusal; returns the
    /// error and asserts that the file is byte-for-byte unchanged.
    fn refused_untouched(path: &std::path::Path) -> String {
        let before = std::fs::read(path).unwrap();
        let err = match CoinStore::open(path) {
            Ok(_) => panic!("the database must be refused"),
            Err(e) => e.to_string(),
        };
        assert_eq!(std::fs::read(path).unwrap(), before, "a refused database is not written to");
        let conn = Connection::open(path).unwrap();
        let journal: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0)).unwrap();
        assert_eq!(journal, "delete", "a refused database is not switched to WAL");
        err
    }

    #[test]
    fn test_newer_schema_is_refused_before_anything_is_written() {
        // A database of a later client (schema 2) whose layout this client
        // does not know: no `tweak`/`k` columns and no `sync_state` table.
        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let conn = Connection::open(tmp.path()).unwrap();
            conn.execute_batch("
                CREATE TABLE detected_coins (coin_id BLOB PRIMARY KEY, spend_data BLOB NOT NULL);
                PRAGMA user_version = 2;
            ").unwrap();
        }
        let err = refused_untouched(tmp.path());
        assert!(err.contains("schema 2") && err.contains("newer"), "unexpected error: {err}");
        assert!(!err.contains("secret key"), "a newer database is not called the old one: {err}");
        let conn = Connection::open(tmp.path()).unwrap();
        let sync_state: i64 = conn
            .query_row("SELECT COUNT(*) FROM sqlite_master WHERE name='sync_state'", [], |row| row.get(0))
            .unwrap();
        assert_eq!(sync_state, 0, "no table is created in a refused database");
    }

    #[test]
    fn test_old_secret_key_schema_is_refused_untouched() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let conn = Connection::open(tmp.path()).unwrap();
            conn.execute_batch("
                CREATE TABLE detected_coins (
                    coin_id BLOB PRIMARY KEY,
                    puzzle_hash BLOB NOT NULL,
                    amount INTEGER NOT NULL,
                    onetime_sk BLOB NOT NULL,
                    block_height INTEGER NOT NULL,
                    parent_coin_id BLOB NOT NULL,
                    detected_at INTEGER NOT NULL
                );
            ").unwrap();
        }
        let err = refused_untouched(tmp.path());
        assert!(err.contains("old schema") && err.contains("secret key"), "unexpected error: {err}");
    }

    #[test]
    fn test_table_without_tweak_columns_is_not_called_the_secret_key_schema() {
        // Schema 0, a detected_coins table with neither onetime_sk nor
        // tweak/k: not written by any version of this client.
        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let conn = Connection::open(tmp.path()).unwrap();
            conn.execute_batch(
                "CREATE TABLE detected_coins (coin_id BLOB PRIMARY KEY, amount INTEGER NOT NULL);",
            )
            .unwrap();
        }
        let err = refused_untouched(tmp.path());
        assert!(!err.contains("secret key"), "unexpected error: {err}");
        assert!(err.contains("tweak") && err.contains("k"), "the missing columns are named: {err}");
    }

    #[test]
    fn test_duplicate_ignored() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();

        let coin_id = [5u8; 32];
        let puzzle_hash = [6u8; 32];
        let tweak = [7u8; 32];
        let parent_coin_id = [8u8; 32];

        store
            .store_detected_coin(&coin_id, &puzzle_hash, 500, &tweak, 0, 50, &parent_coin_id, None, None)
            .unwrap();
        // Insert same coin_id again -- should be silently ignored
        store
            .store_detected_coin(&coin_id, &puzzle_hash, 999, &tweak, 0, 51, &parent_coin_id, None, None)
            .unwrap();

        let coins = store.list_detected_coins().unwrap();
        assert_eq!(coins.len(), 1, "duplicate coin_id should be ignored");
        assert_eq!(coins[0].amount, 500, "original amount should be preserved");
    }

    #[test]
    fn test_sync_state_update() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();

        assert_eq!(store.get_last_scanned_height().unwrap(), 0);
        store.update_last_scanned_height(500).unwrap();
        assert_eq!(store.get_last_scanned_height().unwrap(), 500);
    }

    #[test]
    fn test_sync_state_persistence() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();

        // Open, update height, then drop the store
        {
            let store = CoinStore::open(&path).unwrap();
            store.update_last_scanned_height(42).unwrap();
        }

        // Re-open and verify height persisted
        let store = CoinStore::open(&path).unwrap();
        assert_eq!(store.get_last_scanned_height().unwrap(), 42);
    }

    #[test]
    fn test_reopen_existing_database() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();

        // Open and close (creates schema)
        {
            let _store = CoinStore::open(&path).unwrap();
        }

        // Re-open (schema check should pass)
        let store = CoinStore::open(&path).unwrap();
        assert_eq!(store.get_last_scanned_height().unwrap(), 0);
    }

    #[test]
    fn test_store_with_label() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();

        let coin_id = [10u8; 32];
        let puzzle_hash = [11u8; 32];
        let tweak = [12u8; 32];
        let parent_coin_id = [13u8; 32];

        store.store_detected_coin(&coin_id, &puzzle_hash, 5000, &tweak, 0, 100, &parent_coin_id, Some(1), None).unwrap();

        let coins = store.list_detected_coins().unwrap();
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[0].label, Some(1));
    }

    #[test]
    fn test_mark_coin_spent() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();

        let coin_id = [20u8; 32];
        let puzzle_hash = [21u8; 32];
        let tweak = [22u8; 32];
        let parent_coin_id = [23u8; 32];

        store.store_detected_coin(&coin_id, &puzzle_hash, 3000, &tweak, 0, 100, &parent_coin_id, None, None).unwrap();

        // Initially unspent
        let coins = store.list_detected_coins().unwrap();
        assert_eq!(coins[0].spent_height, None);

        // Mark spent
        store.mark_coin_spent(&coin_id, 200).unwrap();

        let coins = store.list_detected_coins().unwrap();
        assert_eq!(coins[0].spent_height, Some(200));
    }

    #[test]
    fn test_get_balance() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();

        // Store 3 coins: 1000, 2000, 3000
        store.store_detected_coin(&[30u8; 32], &[31u8; 32], 1000, &[32u8; 32], 0, 100, &[33u8; 32], None, None).unwrap();
        store.store_detected_coin(&[34u8; 32], &[35u8; 32], 2000, &[36u8; 32], 0, 101, &[37u8; 32], None, None).unwrap();
        store.store_detected_coin(&[38u8; 32], &[39u8; 32], 3000, &[40u8; 32], 0, 102, &[41u8; 32], None, None).unwrap();

        // All unspent
        let (unspent, spent) = store.get_balance().unwrap();
        assert_eq!(unspent, 6000);
        assert_eq!(spent, 0);

        // Mark first coin spent
        store.mark_coin_spent(&[30u8; 32], 200).unwrap();
        let (unspent, spent) = store.get_balance().unwrap();
        assert_eq!(unspent, 5000);
        assert_eq!(spent, 1000);
    }

    #[test]
    fn test_store_and_list_with_wrapper() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();

        let revocable = Wrapper::revocable([0xa1; 32], [0xb2; 32]);
        let plain = Wrapper::cat([0xc3; 32]);
        store.store_detected_coin(&[1u8; 32], &[2u8; 32], 10, &[3u8; 32], 0, 100, &[4u8; 32], None, Some(&revocable)).unwrap();
        store.store_detected_coin(&[5u8; 32], &[6u8; 32], 20, &[7u8; 32], 1, 101, &[8u8; 32], None, Some(&plain)).unwrap();
        store.store_detected_coin(&[9u8; 32], &[10u8; 32], 30, &[11u8; 32], 0, 102, &[12u8; 32], None, None).unwrap();

        let coins = store.list_detected_coins().unwrap();
        assert_eq!(coins.len(), 3);
        assert_eq!(coins[0].wrapper, Some(revocable));
        assert_eq!(coins[1].wrapper, Some(plain));
        assert_eq!(coins[2].wrapper, None, "an XCH coin has no asset");
        // The stored puzzle hash is the bare one, as given.
        assert_eq!(coins[0].puzzle_hash, [2u8; 32]);
    }

    #[test]
    fn test_list_refuses_malformed_asset_id() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        store.store_detected_coin(&[1u8; 32], &[2u8; 32], 10, &[3u8; 32], 0, 100, &[4u8; 32], None, None).unwrap();
        store.conn.execute("UPDATE detected_coins SET asset_id = X'0102'", []).unwrap();
        let err = match store.list_detected_coins() {
            Ok(_) => panic!("a 2-byte asset ID must be refused"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains(&hex::encode([1u8; 32])), "the error names the coin: {err}");
    }

    #[test]
    fn test_balance_by_asset_separates_assets() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        let asset_a = [0x0a; 32];

        store.store_detected_coin(&[1u8; 32], &[2u8; 32], 1000, &[3u8; 32], 0, 100, &[4u8; 32], None, None).unwrap();
        store.store_detected_coin(&[5u8; 32], &[6u8; 32], 2500, &[7u8; 32], 0, 101, &[8u8; 32], None, None).unwrap();
        store.store_detected_coin(&[9u8; 32], &[10u8; 32], 700, &[11u8; 32], 0, 102, &[12u8; 32], None, Some(&Wrapper::cat(asset_a))).unwrap();
        // A revocable CAT of the same asset ID shares the asset's line.
        store.store_detected_coin(&[13u8; 32], &[14u8; 32], 300, &[15u8; 32], 0, 103, &[16u8; 32], None, Some(&Wrapper::revocable(asset_a, [0x77; 32]))).unwrap();
        store.mark_coin_spent(&[13u8; 32], 200).unwrap();

        assert_eq!(
            store.get_balance_by_asset().unwrap(),
            vec![
                AssetBalance { asset_id: None, unspent: 3500, spent: 0 },
                AssetBalance { asset_id: Some(asset_a), unspent: 700, spent: 300 },
            ]
        );
        assert_eq!(store.get_balance().unwrap(), (3500, 0), "get_balance counts XCH only");
    }

    #[test]
    fn test_balance_by_asset_orders_assets_by_bytes() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        store.store_detected_coin(&[1u8; 32], &[2u8; 32], 5, &[3u8; 32], 0, 100, &[4u8; 32], None, Some(&Wrapper::cat([0xff; 32]))).unwrap();
        store.store_detected_coin(&[5u8; 32], &[6u8; 32], 6, &[7u8; 32], 0, 101, &[8u8; 32], None, Some(&Wrapper::cat([0x01; 32]))).unwrap();
        let ids: Vec<_> = store.get_balance_by_asset().unwrap().into_iter().map(|b| b.asset_id).collect();
        assert_eq!(ids, vec![None, Some([0x01; 32]), Some([0xff; 32])], "XCH first, then asset IDs in byte order");
    }

    #[test]
    fn test_balance_by_asset_does_not_overflow() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();
        let asset = Wrapper::cat([0x42; 32]);
        store.store_detected_coin(&[1u8; 32], &[2u8; 32], u64::MAX, &[3u8; 32], 0, 100, &[4u8; 32], None, Some(&asset)).unwrap();
        store.store_detected_coin(&[5u8; 32], &[6u8; 32], u64::MAX - 1, &[7u8; 32], 1, 100, &[8u8; 32], None, Some(&asset)).unwrap();

        let balances = store.get_balance_by_asset().unwrap();
        assert_eq!(balances.len(), 2);
        assert_eq!(balances[1].asset_id, Some([0x42; 32]));
        assert_eq!(balances[1].unspent, 2 * u64::MAX as u128 - 1);
        assert_eq!(balances[0], AssetBalance { asset_id: None, unspent: 0, spent: 0 });
    }

    #[test]
    fn test_get_unspent_coin_ids() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let store = CoinStore::open(tmp.path()).unwrap();

        let coin_id_1 = [50u8; 32];
        let coin_id_2 = [51u8; 32];

        store.store_detected_coin(&coin_id_1, &[52u8; 32], 1000, &[53u8; 32], 0, 100, &[54u8; 32], None, None).unwrap();
        store.store_detected_coin(&coin_id_2, &[55u8; 32], 2000, &[56u8; 32], 0, 101, &[57u8; 32], None, None).unwrap();

        // Both unspent
        let ids = store.get_unspent_coin_ids().unwrap();
        assert_eq!(ids.len(), 2);

        // Mark first spent
        store.mark_coin_spent(&coin_id_1, 200).unwrap();

        let ids = store.get_unspent_coin_ids().unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0], coin_id_2);
    }
}
