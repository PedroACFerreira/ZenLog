//! `ZenLog` (`zlog`) library root — SIMD log flight-recorder, Drain clustering,
//! multi-line stack-trace stitching, causal `around`/`diff`, and `ZLOGIDX1` tail checkpoints.

pub mod agents;
pub mod around_diff;
pub mod auth;
pub mod cache;
pub mod cli;
pub mod drain;
pub mod multiline;
pub mod rank;
pub mod render;
pub mod simd;
pub mod sketch;
pub mod slicer;
pub mod stream;
pub mod sys;
pub mod telemetry;
pub mod tools;
