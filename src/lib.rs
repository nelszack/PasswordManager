//! Facade over `pm-service` under the historical `password_manager::` paths,
//! used by the integration tests, examples, and fuzz targets. The `pm`
//! executable is `src/main.rs`; the implementation lives in `crates/`.
pub use pm_service::*;

// `app` names the facade by its package name, as the executable did.
extern crate self as password_manager;

/// CLI command dispatch for the `pm` executable. It is compiled here rather
/// than in the binary so the binary stays a thin entry point: a change to the
/// desktop app then relinks `pm` without recompiling the CLI, and after a
/// core or service change the CLI and the desktop crate build in parallel.
#[doc(hidden)]
pub mod app;
