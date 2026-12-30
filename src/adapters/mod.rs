//! Typed operation adapters (spec §5.1, §9.3). Each adapter implements one or
//! more `OpId` variants and runs inside the broker process with minimal
//! privileges. The agent process never links adapter code and never holds
//! vault keys — that separation is the whole point of the broker.

pub mod clipboard;
pub mod db;
pub mod vault;
