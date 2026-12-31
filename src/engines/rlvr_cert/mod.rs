//! Layer 2 Tier-2B 4-Check Deterministic RLVR Environment & Task Certifier (`rebut audit-rlvr`).
//! Allowed Intra-Layer-2 dependency: `engines::pr_gate::types` only (`PrGateFinding`).

mod exec;
mod gold_patch;
mod hygiene;
mod mutation_adequacy;
mod pipeline;
mod setup;
mod stub_probe;
pub mod types;

pub use pipeline::run_rlvr_cert;
pub use types::{
    RLVR_CERT_SCHEMA_VERSION, RlvrCertOptions, RlvrCertReport, RlvrCertRunOutput,
    format_rlvr_harbor_json,
};
