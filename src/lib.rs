//! ValidMail: High-performance multi-stage asynchronous email validation library.

pub mod cli;
pub mod config;
pub mod utils;
pub mod validator;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
