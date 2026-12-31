//! Layer 2 Tier-2C Pure-Rust Ed25519 DSSE (`in-toto` v1) Signing & Offline Verification.
//! Allowed Intra-Layer-2 dependencies: `engines::pr_gate::{types, waivers}` and `engines::rlvr_cert::types`.

mod keys;
mod sign;
mod types;
mod verify;

pub use keys::{
    generate_ed25519_keypair, keyid_for_verifying_key, load_signing_key_fail_fast,
    parse_signing_key, parse_verifying_key, write_bytes_atomic, write_receipt_atomic,
};
pub use sign::{sign_pr_gate_report, sign_pr_gate_report_with_meta, sign_rlvr_report};
pub use types::{
    DSSE_PAYLOAD_TYPE, DsseEnvelope, DsseSignature, IN_TOTO_STATEMENT_TYPE, InTotoStatement,
    InTotoSubject, KeygenOutput, REBUT_RLVR_PREDICATE_TYPE, REBUT_VERIFICATION_PREDICATE_TYPE,
    ReceiptVerificationResult, RlvrPredicate, VerificationPredicate, VerifyReceiptOptions,
    dsse_pae,
};
pub use verify::verify_receipt_file;
