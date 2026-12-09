//! Facade over `pm-service` under the historical `password_manager::` paths,
//! used by the integration tests, examples, and fuzz targets. The `pm`
//! executable is `src/main.rs`; the implementation lives in `crates/`.
pub use pm_service::*;
