//! All proxy structures for communicating using AT-SPI.
//! Each proxy uses a different interface for communication.

#![deny(
    clippy::all,
    clippy::pedantic,
    clippy::cargo,
    unsafe_code,
    rustdoc::all
)]
#![allow(clippy::multiple_crate_versions)]

pub use atspi_common as common;

pub mod bus;
pub use common::{events, AtspiError, CoordType, Interface, InterfaceSet};

pub mod socket;
