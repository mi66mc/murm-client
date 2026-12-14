pub mod bundle;
pub mod delegation;
pub mod discovery;
pub mod error;
pub mod event;
pub mod json;
pub mod keys;
pub mod pow;
pub mod publication;
pub mod social;
pub mod store;
pub mod transport;

use std::path::PathBuf;

use directories::ProjectDirs;

/// Returns the default per-user application data directory for `murm-client`.
pub fn default_data_dir() -> PathBuf {
    if let Some(dirs) = ProjectDirs::from("org", "murm", "murm-client") {
        dirs.data_local_dir().to_path_buf()
    } else {
        PathBuf::from(".murm-client")
    }
}
