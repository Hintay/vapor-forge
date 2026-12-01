use std::path::PathBuf;

/// Return the on-disk path for durable sync data.
pub fn default_sync_journal_path() -> Option<PathBuf> {
    vapor_forge_core::paths::data_dir().map(|dir| dir.join("sync-journal.stry"))
}
