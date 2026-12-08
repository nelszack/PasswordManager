//! The Iced desktop app. It never opens a vault itself: every vault operation
//! goes through the service's authenticated client, while types, configuration,
//! and password generation come from `pm-service`. `pm` (the root package) calls
//! [`gui::run`] and [`gui::instance::forward`] when started without a command.
pub mod gui;

/// The benchmark harness shared with the core suite (same JSON records).
#[cfg(test)]
#[path = "../../pm-core/src/benchmarks.rs"]
mod benchmarks;
