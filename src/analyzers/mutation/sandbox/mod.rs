//! Isolated mutation sandbox (`MutationSandbox`), Python editable-install redirect shim,
//! and panic-safe RAII lock/restore guards (`RepoMutationLockGuard`, `FileRestoreGuard`).

mod copy;
mod lock;
mod pyshim;

pub use copy::MutationSandbox;
pub use lock::{FileRestoreGuard, RepoMutationLockGuard};
#[allow(unused_imports)]
pub use pyshim::DEFAULT_MAX_SANDBOX_FILE_MB;
pub(crate) use pyshim::{strip_windows_verbatim_prefix, write_file_replacing};
