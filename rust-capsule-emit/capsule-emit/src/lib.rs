// SPDX-License-Identifier: Apache-2.0
//! `capsule-emit` moved to [`capsule-evidence`](https://crates.io/crates/capsule-evidence).
//!
//! This final release re-exports it, so `capsule_emit::...` paths keep resolving while you
//! change your dependency to `capsule-evidence` and your imports to `capsule_evidence`.
pub use capsule_evidence::*;
