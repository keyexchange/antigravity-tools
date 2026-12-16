//! Low-write 4-tier SQLite persistence, tamper-evident SHA-256 audit log,
//! storage write-amplification benchmark, and safety-interlocked guardrails.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

#![forbid(unsafe_code)]

pub mod benchmark;
pub mod guardrails;
pub mod store;

pub use benchmark::run_storage_benchmark;
pub use guardrails::{
    apply_workspace_exclusions, check_process_interlock, cycle_execute, cycle_preflight,
    execute_process_action, is_safe_executable, remediate_paths, remediate_paths_locked,
    restore_quarantine_item, restore_quarantine_item_locked, sanitize_update_output,
    update_component_locked, PolicyEvaluator, PosixProcessControl, ProcessControl, RestoreError,
    SystemUpdaterRunner, UpdaterOutput, UpdaterRunner, UpdaterSearchConfig,
    ALLOWED_UPDATE_COMPONENTS, ALLOWED_VSCODE_EXTENSION_ID, UPDATE_CLI_TIMEOUT,
    UPDATE_OPEN_TIMEOUT, UPDATE_OUTPUT_MAX_BYTES,
};
pub use store::{FlushReport, Store, StoreError};
