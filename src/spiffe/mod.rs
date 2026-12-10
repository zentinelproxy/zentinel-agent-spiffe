//! SPIFFE/SPIRE integration modules.
//!
//! This module provides:
//! - Certificate parsing and SPIFFE ID extraction
//! - SVID validation against trust bundles
//! - SPIRE Workload API client

mod validation;
mod workload_api;

#[cfg(test)]
pub use validation::extract_spiffe_id_from_cert;
pub use validation::{decode_verified_chain, validate_certificate_chain, ValidationResult};
pub use workload_api::{TrustBundleCache, WorkloadApiClient};
