//! `ZenLog` (`zlog`) library root — SIMD log flight-recorder, Drain clustering,
//! multi-line stack-trace stitching, causal `around`/`diff`, `ZLOGIDX1` tail checkpoints,
//! and SHA-256-verified GitHub Releases self-update.

pub mod agents;
pub mod around_diff;
pub mod auth;
pub mod cache;
pub mod cli;
pub mod drain;
pub mod multiline;
pub mod rank;
pub mod render;
pub mod self_update;
pub mod simd;
pub mod sketch;
pub mod slicer;
pub mod stream;
pub mod sys;
pub mod telemetry;
pub mod tools;
