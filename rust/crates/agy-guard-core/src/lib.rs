//! Core domain models, deterministic parsers, forensic scanner, telemetry
//! collector, and diagnostic exporters for Antigravity Guard (`agy-guard-rs`).
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

#![forbid(unsafe_code)]

pub mod collector;
pub mod config;
pub mod exporter;
pub mod models;
pub mod parsers;
pub mod scanner;

/// Semantic version of the Antigravity Guard Rust edition.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Shared wire-contract schema version.
pub const SCHEMA_VERSION: &str = "1.0.0";

/// Edition identifier emitted in API responses and reports.
pub const EDITION: &str = "rust";

/// Canonical SQLite persistence schema mirrored from `contracts/schema.sql`.
pub const SCHEMA_SQL: &str = include_str!("../data/schema.sql");

/// Embedded advisory catalog and nominal TBW presets mirrored from `contracts/advisories.json`.
pub const ADVISORIES_JSON: &str = include_str!("../data/advisories.json");
