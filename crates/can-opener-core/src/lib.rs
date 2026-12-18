//! Can-Opener core: the clean-room rebuild pipeline

pub mod agent;
pub mod audit;
pub mod error;
pub mod license;
pub mod model;
pub mod run;
pub mod sandbox;
pub mod stages;
pub mod target;
pub mod terms;
mod util;

pub use error::{Error, Result};
