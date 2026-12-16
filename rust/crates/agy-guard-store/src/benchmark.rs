//! Bounded temporary-directory storage write-amplification benchmark.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use crate::store::StoreError;
use agy_guard_core::models::{BenchmarkModeResult, StorageBenchmarkReport};
use agy_guard_core::parsers::round2;
use rusqlite::{params, Connection};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::time::Instant;

fn file_len(p: &Path) -> u64 {
    fs::metadata(p).map_or(0, |m| m.len())
}

fn db_and_wal_len(db: &Path) -> (u64, u64) {
    let wal = Path::new(&format!("{}-wal", db.display())).to_path_buf();
    (file_len(db), file_len(&wal))
}

/// Measure real temporary-directory bytes written across three persistence modes:
/// `naive_json_rewrite`, `naive_sqlite_32k_full`, and `coalesced_sqlite_4k_strict`.
///
/// The temporary directory is deleted automatically when this function returns.
pub fn run_storage_benchmark(sample_count: usize) -> Result<StorageBenchmarkReport, StoreError> {
    if !(1..=5_000).contains(&sample_count) {
        return Err(StoreError::InvalidInput(
            "sample_count must be between 1 and 5000".to_string(),
        ));
    }
    let dir = tempfile::tempdir().map_err(|e| StoreError::Io(e.to_string()))?;
    let flush_batch_size = sample_count.min(60);

    // 1. naive_json_rewrite: full-file rewrite on every sample (O(N^2) bytes).
    let json_path = dir.path().join("naive.json");
    let t0 = Instant::now();
    let mut rows = Vec::with_capacity(sample_count);
    let mut json_written = 0u64;
    for i in 0..sample_count {
        rows.push(json!({
            "ts_ms": 1_760_000_000_000i64 + (i as i64) * 2000,
            "cpu_pct": (i % 100) as f64 * 0.5,
            "mem_used_bytes": 8_000_000_000u64 + (i as u64) * 4096,
            "disk_write_bps": (i as u64) * 1024,
            "swap_used_bytes": 1_048_576u64,
            "health_score": 95,
            "note": "periodic telemetry sample payload"
        }));
        let encoded = serde_json::to_vec(&rows).map_err(|e| StoreError::Io(e.to_string()))?;
        fs::write(&json_path, &encoded).map_err(|e| StoreError::Io(e.to_string()))?;
        json_written = json_written.saturating_add(encoded.len() as u64);
    }
    let json_elapsed = round2(t0.elapsed().as_secs_f64() * 1000.0);
    let json_final = file_len(&json_path);

    // 2. naive_sqlite_32k_full: 32 KiB pages, 1 transaction per sample, FULL sync.
    let db32_path = dir.path().join("naive_32k.db");
    let t1 = Instant::now();
    let conn32 = Connection::open(&db32_path)?;
    conn32.execute_batch(
        "PRAGMA page_size = 32768;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE samples (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts_ms INTEGER NOT NULL,
             cpu_pct REAL NOT NULL,
             mem_used_bytes INTEGER NOT NULL,
             disk_write_bps REAL NOT NULL,
             swap_used_bytes INTEGER NOT NULL,
             health_score INTEGER NOT NULL,
             payload TEXT NOT NULL
         );
         CREATE INDEX idx_samples_ts ON samples(ts_ms);",
    )?;
    let (mut prev_db32, mut prev_wal32) = db_and_wal_len(&db32_path);
    let mut written32 = prev_db32.saturating_add(prev_wal32);
    let mut wal_peak32 = prev_wal32;
    for i in 0..sample_count {
        conn32.execute(
            "INSERT INTO samples (ts_ms, cpu_pct, mem_used_bytes, disk_write_bps, swap_used_bytes, health_score, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                1_760_000_000_000i64 + (i as i64) * 2000,
                (i % 100) as f64 * 0.5,
                8_000_000_000i64 + (i as i64) * 4096,
                (i as f64) * 1024.0,
                1_048_576i64,
                95i64,
                "periodic telemetry sample payload",
            ],
        )?;
        let (cdb, cwal) = db_and_wal_len(&db32_path);
        written32 = written32
            .saturating_add(cdb.saturating_sub(prev_db32))
            .saturating_add(cwal.saturating_sub(prev_wal32));
        wal_peak32 = wal_peak32.max(cwal);
        prev_db32 = cdb;
        prev_wal32 = cwal;
    }
    let _ = conn32.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let (final_db32, final_wal32) = db_and_wal_len(&db32_path);
    written32 = written32.saturating_add(final_db32.saturating_sub(prev_db32));
    drop(conn32);
    let elapsed32 = round2(t1.elapsed().as_secs_f64() * 1000.0);

    // 3. coalesced_sqlite_4k_strict: 4 KiB pages, STRICT WITHOUT ROWID, 1-min RAM rollups flushed in batches.
    let db4_path = dir.path().join("coalesced_4k.db");
    let t2 = Instant::now();
    let mut conn4 = Connection::open(&db4_path)?;
    conn4.execute_batch(
        "PRAGMA page_size = 4096;
         PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;
         PRAGMA wal_autocheckpoint = 256;
         CREATE TABLE rollups_1m (
             bucket_ts_ms INTEGER PRIMARY KEY,
             sample_count INTEGER NOT NULL,
             cpu_avg_pct REAL NOT NULL,
             mem_used_avg_bytes INTEGER NOT NULL,
             disk_write_max_bps REAL NOT NULL,
             swap_used_max_bytes INTEGER NOT NULL,
             health_score_min INTEGER NOT NULL
         ) STRICT, WITHOUT ROWID;",
    )?;
    let (mut prev_db4, mut prev_wal4) = db_and_wal_len(&db4_path);
    let mut written4 = prev_db4.saturating_add(prev_wal4);
    let mut wal_peak4 = prev_wal4;
    let mut tx_count4 = 0u64;
    let mut buckets: std::collections::BTreeMap<i64, (i64, f64, i64, f64)> =
        std::collections::BTreeMap::new();
    for i in 0..sample_count {
        let ts = 1_760_000_000_000i64 + (i as i64) * 2000;
        let b = (ts / 60_000) * 60_000;
        let e = buckets.entry(b).or_insert((0, 0.0, 0, 0.0));
        e.0 += 1;
        e.1 += (i % 100) as f64 * 0.5;
        e.2 = 8_000_000_000i64 + (i as i64) * 4096;
        e.3 = e.3.max((i as f64) * 1024.0);

        if (i + 1) % flush_batch_size == 0 || i + 1 == sample_count {
            let tx = conn4.transaction()?;
            for (&bk, &(cnt, cpu_sum, mem, wmax)) in &buckets {
                tx.execute(
                    "INSERT INTO rollups_1m (bucket_ts_ms, sample_count, cpu_avg_pct, mem_used_avg_bytes, disk_write_max_bps, swap_used_max_bytes, health_score_min)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 95)
                     ON CONFLICT(bucket_ts_ms) DO UPDATE SET
                       sample_count = excluded.sample_count,
                       cpu_avg_pct = excluded.cpu_avg_pct,
                       mem_used_avg_bytes = excluded.mem_used_avg_bytes,
                       disk_write_max_bps = excluded.disk_write_max_bps",
                    params![bk, cnt, cpu_sum / cnt as f64, mem, wmax, 1_048_576i64],
                )?;
            }
            tx.commit()?;
            buckets.clear();
            tx_count4 += 1;
            let (cdb, cwal) = db_and_wal_len(&db4_path);
            written4 = written4
                .saturating_add(cdb.saturating_sub(prev_db4))
                .saturating_add(cwal.saturating_sub(prev_wal4));
            wal_peak4 = wal_peak4.max(cwal);
            prev_db4 = cdb;
            prev_wal4 = cwal;
        }
    }
    let _ = conn4.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let (final_db4, final_wal4) = db_and_wal_len(&db4_path);
    written4 = written4.saturating_add(final_db4.saturating_sub(prev_db4));
    drop(conn4);
    let elapsed4 = round2(t2.elapsed().as_secs_f64() * 1000.0);

    let base = written4.max(1) as f64;
    let sc = sample_count as f64;
    let modes = vec![
        BenchmarkModeResult {
            mode: "naive_json_rewrite".to_string(),
            label: "Full JSON file rewrite per sample".to_string(),
            page_size: 0,
            transactions: sample_count as u64,
            bytes_written_est: json_written,
            final_file_bytes: json_final,
            wal_peak_bytes: 0,
            elapsed_ms: json_elapsed,
            bytes_per_sample: round2(json_written as f64 / sc),
            amp_vs_coalesced: round2(json_written as f64 / base),
        },
        BenchmarkModeResult {
            mode: "naive_sqlite_32k_full".to_string(),
            label: "SQLite 32 KiB pages, 1 tx/sample, FULL sync".to_string(),
            page_size: 32_768,
            transactions: sample_count as u64,
            bytes_written_est: written32,
            final_file_bytes: final_db32.saturating_add(final_wal32),
            wal_peak_bytes: wal_peak32,
            elapsed_ms: elapsed32,
            bytes_per_sample: round2(written32 as f64 / sc),
            amp_vs_coalesced: round2(written32 as f64 / base),
        },
        BenchmarkModeResult {
            mode: "coalesced_sqlite_4k_strict".to_string(),
            label: "SQLite 4 KiB STRICT, coalesced 1m rollups".to_string(),
            page_size: 4_096,
            transactions: tx_count4,
            bytes_written_est: written4,
            final_file_bytes: final_db4.saturating_add(final_wal4),
            wal_peak_bytes: wal_peak4,
            elapsed_ms: elapsed4,
            bytes_per_sample: round2(written4 as f64 / sc),
            amp_vs_coalesced: 1.0,
        },
    ];

    Ok(StorageBenchmarkReport {
        sample_count,
        flush_batch_size,
        modes,
    })
}
