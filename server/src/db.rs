//! redb Database Layer — replaces unmaintained sled 0.34
//!
//! Provides `RedbTree` (insert / get / remove / scan_prefix / iter) and
//! `DbState` with the four named tables the server uses.
//! Each mutation opens its own write-transaction and commits immediately,
//! so no external flush is required on shutdown.

use redb::{Database, ReadableTable, TableDefinition};
use std::path::Path;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Table definitions — all keys and values are raw byte slices
// ---------------------------------------------------------------------------

const T_PREKEYS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("prekeys");
const T_DEDUP: TableDefinition<&[u8], &[u8]> = TableDefinition::new("dedup");
const T_QUEUE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("queue");
const T_CHALLENGES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("challenges");
const T_STORAGE_COUNTER: TableDefinition<&[u8], &[u8]> = TableDefinition::new("storage_counter");
const T_DEVICE_LINKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("device_links");

#[derive(Clone, Copy, Debug)]
pub(crate) enum TableKind {
    Prekeys,
    Dedup,
    Queue,
    Challenges,
    StorageCounter,
    DeviceLinks,
}

// ---------------------------------------------------------------------------
// RedbTree — drop-in replacement for sled::Tree
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct RedbTree {
    db: Arc<Database>,
    kind: TableKind,
}

impl RedbTree {
    fn table_def(&self) -> TableDefinition<'static, &'static [u8], &'static [u8]> {
        match self.kind {
            TableKind::Prekeys => T_PREKEYS,
            TableKind::Dedup => T_DEDUP,
            TableKind::Queue => T_QUEUE,
            TableKind::Challenges => T_CHALLENGES,
            TableKind::StorageCounter => T_STORAGE_COUNTER,
            TableKind::DeviceLinks => T_DEVICE_LINKS,
        }
    }

    /// Atomic monotonic compare-and-set for u64 counters stored as 8-byte LE.
    ///
    /// In a single write transaction: accepts and stores `new_val` when no
    /// value exists or `new_val >= current` (equal is an idempotent retry);
    /// rejects (returns `Ok(false)`) when `new_val < current`. A malformed
    /// existing value (length != 8) is also rejected. This is what makes
    /// the storage anchor monotonic: no authenticated request can ever
    /// lower the anchored sequence.
    pub fn cas_max_u64(
        &self,
        key: impl AsRef<[u8]>,
        new_val: u64,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        let write_txn = self.db.begin_write()?;
        let accepted = {
            let mut table = write_txn.open_table(self.table_def())?;
            let current: Option<Vec<u8>> =
                table.get(key.as_ref())?.map(|guard| guard.value().to_vec());
            let accept = match current {
                None => true,
                Some(bytes) if bytes.len() == 8 => {
                    new_val >= u64::from_le_bytes(bytes.try_into().unwrap_or([0u8; 8]))
                }
                Some(_) => false,
            };
            if accept {
                table.insert(key.as_ref(), new_val.to_le_bytes().as_ref())?;
            }
            accept
        };
        if accepted {
            write_txn.commit()?;
        }
        Ok(accepted)
    }

    /// Atomic anchor commit (RT-03 final-review): the stored record is
    /// `(sequence: u64 LE) || (snapshot_digest: 32 bytes)` (40 bytes;
    /// legacy 8-byte records read as seq with an all-zero digest).
    /// Rules, all inside ONE write transaction:
    /// - no record: accept iff `expected_previous == 0 && new_sequence == 1`;
    /// - record `(s, d)`: idempotent retry iff `new_sequence == s` and
    ///   `digest == d` (no write); otherwise accept iff
    ///   `s == expected_previous && new_sequence == expected_previous + 1`.
    ///
    /// Returns true on committed/idempotent-accepted, false on conflict.
    pub fn commit_anchor_record(
        &self,
        key: impl AsRef<[u8]>,
        expected_previous: u64,
        new_sequence: u64,
        digest: &[u8; 32],
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        let write_txn = self.db.begin_write()?;
        let accepted = {
            let mut table = write_txn.open_table(self.table_def())?;
            let current: Option<Vec<u8>> = table.get(key.as_ref())?.map(|g| g.value().to_vec());
            let (cur_seq, cur_digest): (u64, [u8; 32]) = match &current {
                None => (0, [0u8; 32]),
                Some(v) if v.len() == 8 => (
                    u64::from_le_bytes(v.as_slice().try_into().unwrap_or([0u8; 8])),
                    [0u8; 32],
                ),
                Some(v) if v.len() == 40 => {
                    let seq = u64::from_le_bytes(v[0..8].try_into().unwrap_or([0u8; 8]));
                    let mut d = [0u8; 32];
                    d.copy_from_slice(&v[8..40]);
                    (seq, d)
                }
                Some(_) => (u64::MAX, [0u8; 32]), // malformed: never matches
            };
            let has_record = current.is_some();
            if has_record && new_sequence == cur_seq && *digest == cur_digest {
                true // idempotent retry: exact same commit offered again
            } else if cur_seq == expected_previous && new_sequence == expected_previous + 1 {
                let mut record = Vec::with_capacity(40);
                record.extend_from_slice(&new_sequence.to_le_bytes());
                record.extend_from_slice(digest);
                table.insert(key.as_ref(), record.as_slice())?;
                true
            } else {
                false
            }
        };
        if accepted {
            write_txn.commit()?;
        }
        Ok(accepted)
    }

    /// Atomically increment a u64-LE counter if the result stays within
    /// `max`. Single write transaction (RT-09 quota race fix): returns the
    /// new value, or None without writing when the cap would be exceeded.
    pub fn incr_u64_if_le(
        &self,
        key: impl AsRef<[u8]>,
        delta: u64,
        max: u64,
    ) -> Result<Option<u64>, Box<dyn std::error::Error + Send + Sync>> {
        let write_txn = self.db.begin_write()?;
        let result = {
            let mut table = write_txn.open_table(self.table_def())?;
            let current: u64 = table
                .get(key.as_ref())?
                .and_then(|g| {
                    let v = g.value();
                    if v.len() == 8 {
                        u64::from_le_bytes(v.try_into().unwrap_or([0u8; 8])).into()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            match current.checked_add(delta) {
                Some(new) if new <= max => {
                    table.insert(key.as_ref(), new.to_le_bytes().as_ref())?;
                    Some(new)
                }
                _ => None,
            }
        };
        if result.is_some() {
            write_txn.commit()?;
        }
        Ok(result)
    }

    /// Insert or overwrite a key-value pair.
    /// Opens a short-lived write transaction and commits immediately.
    pub fn insert(
        &self,
        key: impl AsRef<[u8]>,
        value: impl AsRef<[u8]>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(self.table_def())?;
            table.insert(key.as_ref(), value.as_ref())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Look up a key.  Returns `Ok(None)` when the key or table is absent.
    pub fn get(
        &self,
        key: impl AsRef<[u8]>,
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(self.table_def()) {
            Ok(t) => t,
            Err(_) => return Ok(None),
        };
        match table.get(key.as_ref())? {
            Some(guard) => Ok(Some(guard.value().to_vec())),
            None => Ok(None),
        }
    }

    /// Remove a key.  Returns the old value if it existed.
    pub fn remove(
        &self,
        key: impl AsRef<[u8]>,
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let write_txn = self.db.begin_write()?;
        let result;
        {
            let mut table = write_txn.open_table(self.table_def())?;
            let removed = table.remove(key.as_ref())?;
            result = match removed {
                Some(guard) => Ok(Some(guard.value().to_vec())),
                None => Ok(None),
            };
        }
        write_txn.commit()?;
        result
    }

    /// Iterate over all entries whose key starts with `prefix`.
    /// Returns owned data so callers do not need to fight redb lifetimes.
    pub fn scan_prefix(&self, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let read_txn = match self.db.begin_read() {
            Ok(txn) => txn,
            Err(_) => return Vec::new(),
        };
        let table = match read_txn.open_table(self.table_def()) {
            Ok(t) => t,
            Err(_) => return Vec::new(),
        };
        let iter = match table.range::<&[u8]>(prefix..) {
            Ok(i) => i,
            Err(_) => return Vec::new(),
        };
        iter.map(|r| r.map(|(k, v)| (k.value().to_vec(), v.value().to_vec())))
            .take_while(|r| {
                r.as_ref()
                    .map(|(k, _)| k.starts_with(prefix))
                    .unwrap_or(false)
            })
            .filter_map(|r| r.ok())
            .collect()
    }

    /// Iterate over every entry in the table.
    pub fn iter(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let read_txn = match self.db.begin_read() {
            Ok(txn) => txn,
            Err(_) => return Vec::new(),
        };
        let table = match read_txn.open_table(self.table_def()) {
            Ok(t) => t,
            Err(_) => return Vec::new(),
        };
        let iter = match table.range::<&[u8]>(..) {
            Ok(i) => i,
            Err(_) => return Vec::new(),
        };
        iter.filter_map(|r| {
            r.ok()
                .map(|(k, v)| (k.value().to_vec(), v.value().to_vec()))
        })
        .collect()
    }
}

// ---------------------------------------------------------------------------
// DbState — owned set of tables; mirrors the old sled-backed struct
// ---------------------------------------------------------------------------

pub struct DbState {
    #[allow(dead_code)]
    pub db: Arc<Database>,
    pub tree_prekeys: RedbTree,
    pub tree_dedup: RedbTree,
    pub tree_queue: RedbTree,
    pub tree_challenges: RedbTree,
    pub tree_storage_counter: RedbTree,
    pub tree_device_links: RedbTree,
}

/// Open (or create) the redb database at `path` and ensure all four tables
/// exist.
pub(crate) fn open_db(
    path: impl AsRef<Path>,
) -> Result<DbState, Box<dyn std::error::Error + Send + Sync>> {
    let db = Arc::new(Database::create(path)?);

    // Ensure tables exist — open_table on a WriteTransaction creates them.
    {
        let write_txn = db.begin_write()?;
        write_txn.open_table(T_PREKEYS).ok();
        write_txn.open_table(T_DEDUP).ok();
        write_txn.open_table(T_QUEUE).ok();
        write_txn.open_table(T_CHALLENGES).ok();
        write_txn.open_table(T_STORAGE_COUNTER).ok();
        write_txn.open_table(T_DEVICE_LINKS).ok();
        write_txn.commit()?;
    }

    let make = |kind: TableKind| RedbTree {
        db: db.clone(),
        kind,
    };

    Ok(DbState {
        db: db.clone(),
        tree_prekeys: make(TableKind::Prekeys),
        tree_dedup: make(TableKind::Dedup),
        tree_queue: make(TableKind::Queue),
        tree_challenges: make(TableKind::Challenges),
        tree_storage_counter: make(TableKind::StorageCounter),
        tree_device_links: make(TableKind::DeviceLinks),
    })
}

impl DbState {
    /// Atomically check-and-insert a dedup marker AND queue entry in ONE
    /// write transaction spanning both tables (RT-09). Returns true iff
    /// both were inserted; false iff a fresh dedup marker already existed
    /// (duplicate within the 48h window) — in that case nothing is written.
    pub fn insert_queue_with_dedup(
        &self,
        dedup_key: &[u8],
        dedup_val: &[u8],
        queue_key: &[u8],
        queue_val: &[u8],
        now_unix: i64,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        let write_txn = self.db.begin_write()?;
        let inserted = {
            let mut dedup = write_txn.open_table(T_DEDUP)?;
            let duplicate = match dedup.get(dedup_key)? {
                Some(existing) => {
                    let v = existing.value();
                    v.len() == 8
                        && i64::from_le_bytes(v.try_into().unwrap_or([0u8; 8]))
                            > now_unix - 48 * 3600
                }
                None => false,
            };
            if duplicate {
                false
            } else {
                dedup.insert(dedup_key, dedup_val)?;
                let mut queue = write_txn.open_table(T_QUEUE)?;
                queue.insert(queue_key, queue_val)?;
                true
            }
        };
        if inserted {
            write_txn.commit()?;
        }
        Ok(inserted)
    }
}
