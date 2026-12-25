//! rsign: zsign's signing engine for iOS apps, in Rust.
//!
//! ```no_run
//! # fn main() -> Result<(), String> {
//! use rsign::{bundle, pack, sign::Asset, zip};
//! use std::{fs, path::Path};
//!
//! let read = |p| fs::read(p).map_err(|e| e.to_string());
//! let asset = Asset::load(&read("cert.p12")?, "password", &read("dev.mobileprovision")?, None)?;
//! zip::extract(Path::new("in.ipa"), Path::new("work"), None)?;
//! bundle::sign_folder(Path::new("work/Payload/My.app"), &asset, false)?;
//! pack::write(Path::new("work/Payload/My.app"), Path::new("out.ipa"), 1, Some(Path::new("in.ipa")), None)
//! # }
//! ```
//!
//! [`change::Changes`] gives the app another ID or name before it is signed, or a library to load.
//!
//! The same for C is in [`capi`]. Work is spread over rayon's current thread pool.

mod apple_certs;
pub mod bundle;
pub mod capi;
pub mod change;
mod deflate;
pub mod dylib;
pub mod files;
pub mod hash;
#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
mod lanes;
pub mod macho;
pub mod ocsp;
pub mod pack;
pub mod plists;
pub mod sign;
pub mod verify;
pub mod zip;
