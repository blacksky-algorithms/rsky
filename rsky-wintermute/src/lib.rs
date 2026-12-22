#![deny(
    deprecated_safe,
    future_incompatible,
    let_underscore,
    keyword_idents,
    nonstandard_style,
    refining_impl_trait,
    rust_2018_compatibility,
    rust_2018_idioms,
    rust_2021_compatibility,
    rust_2024_compatibility,
    unused,
    warnings,
    clippy::all,
    clippy::cargo,
    clippy::dbg_macro,
    clippy::expect_used,
    clippy::iter_over_hash_type,
    clippy::nursery,
    clippy::pathbuf_init_then_push,
    clippy::pedantic,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::renamed_function_params,
    clippy::str_to_string,
    clippy::string_to_string,
    clippy::unused_result_ok,
    clippy::unwrap_used
)]
#![allow(clippy::too_many_lines)]
#![allow(
    clippy::cargo_common_metadata,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::missing_safety_doc,
    clippy::multiple_crate_versions,
    clippy::redundant_feature_names
)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod actor_handle;
pub mod backfiller;
pub mod config;
pub mod indexer;
pub mod ingester;
pub mod metrics;
pub mod outbound;
pub mod reconcile;
pub mod shutdown;
pub mod spaces;
pub mod storage;
pub mod types;

use std::sync::atomic::AtomicBool;

pub static SHUTDOWN: AtomicBool = AtomicBool::new(false);
