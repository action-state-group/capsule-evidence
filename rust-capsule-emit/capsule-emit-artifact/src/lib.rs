// SPDX-License-Identifier: Apache-2.0
//! `capsule-emit-artifact` moved to
//! [`capsule-evidence-artifact`](https://crates.io/crates/capsule-evidence-artifact).
//!
//! This final release re-exports it, so `capsule_emit_artifact::...` paths keep resolving while you
//! change your dependency to `capsule-evidence-artifact` and your imports to `capsule_evidence_artifact`.
pub use capsule_evidence_artifact::*;
