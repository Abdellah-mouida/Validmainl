//! ValidMail: High-performance multi-stage asynchronous email validation library.

pub mod cli;
pub mod config;
pub mod engine;
pub mod output;
pub mod utils;
pub mod validator;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
