use std::collections::{HashMap, VecDeque};
use std::io::{Cursor, Read};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use vapor_forge_cloud_core::{BackendError, FileMetadata, HttpTarget};

use crate::store::BoundDownload;
use crate::{FolderStore, SaveOperation, StagedFile};

/// A name under the reserved `.invalid` domain: a request that the HTTP hook
/// does not complete in process cannot resolve it and reach another host.
pub const LOCAL_TRANSFER_AUTHORITY: &str = "vapor-forge.invalid";
/// Largest request body the HTTP hook completes in process.
pub const MAX_LOCAL_TRANSFER_BYTES: u64 = 512 * 1024 * 1024;
const TRANSFER_TTL: Duration = Duration::from_secs(15 * 60);
const TRANSFER_CAPACITY: usize = 4096;

pub enum LocalTransferOutcome {
    Upload(Result<(), BackendError>),
    Download(Result<Vec<u8>, BackendError>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalTransferContract {
    Upload { transfer_size: u64 },
    Download,
}

struct UploadTransfer {
    store: FolderStore,
    operation: SaveOperation,
    path: String,
    transfer_size: u64,
    metadata: FileMetadata,
    result: Mutex<Option<Result<StagedFile, BackendError>>>,
}

enum TransferOperation {
    Upload(Arc<UploadTransfer>),
    Download { download: BoundDownload },
}

struct IssuedTransfer {
    token: String,
    expires_at: Instant,
    operation: TransferOperation,
}

#[derive(Default)]
struct TransferRegistry {
    by_token: HashMap<String, IssuedTransfer>,
    order: VecDeque<String>,
}

pub fn issue_upload(
    store: FolderStore,
    operation: SaveOperation,
    path: String,
    transfer_size: u64,
    metadata: FileMetadata,
) -> Result<(String, HttpTarget), BackendError> {
    if transfer_size > MAX_LOCAL_TRANSFER_BYTES
        || metadata.raw_size > crate::store::MAX_SAVE_FILE_BYTES
    {
        return Err(permanent("local cloud file exceeds the supported size"));
    }
    let token = next_token()?;
    insert(IssuedTransfer {
        token: token.clone(),
        expires_at: Instant::now() + TRANSFER_TTL,
        operation: TransferOperation::Upload(Arc::new(UploadTransfer {
            store,
            operation,
            path,
            transfer_size,
            metadata,
            result: Mutex::new(None),
        })),
    })?;
    Ok((token.clone(), target("upload", &token)))
}

pub fn issue_download(
    store: FolderStore,
    app_id: u32,
    path: String,
) -> Result<(FileMetadata, HttpTarget), BackendError> {
    let (entry, download) = store.bind_download(app_id, &path)?;
    let token = next_token()?;
    insert(IssuedTransfer {
        token: token.clone(),
        expires_at: Instant::now() + TRANSFER_TTL,
        operation: TransferOperation::Download { download },
    })?;
    Ok((entry.metadata, target("download", &token)))
}

pub fn intercept_transfer(
    authority: &str,
    path: &str,
    body: &[u8],
) -> Option<LocalTransferOutcome> {
    if !authority.eq_ignore_ascii_case(LOCAL_TRANSFER_AUTHORITY) {
        return None;
    }
    let (kind, token) = parse_target(path)?;
    let operation = {
        let mut registry = registry().lock().ok()?;
        remove_expired(&mut registry, Instant::now());
        match registry.by_token.get(token)?.operation {
            TransferOperation::Upload(ref upload) if kind == "upload" => {
                TransferOperation::Upload(Arc::clone(upload))
            }
            TransferOperation::Download { .. } if kind == "download" => {
                let issued = registry.by_token.remove(token)?;
                registry.order.retain(|queued| queued != token);
                issued.operation
            }
            _ => return None,
        }
    };

    Some(match operation {
        TransferOperation::Upload(upload) => {
            // A failed attempt does not settle the upload: the next request
            // for the target is judged on its own body.
            let staged = upload
                .result
                .lock()
                .ok()
                .and_then(|result| result.clone())
                .and_then(Result::ok);
            let result = match staged {
                Some(staged) => Ok(staged),
                None => complete_upload_body(&upload, body),
            };
            if let Ok(mut status) = upload.result.lock() {
                *status = Some(result.clone());
            }
            LocalTransferOutcome::Upload(result.map(|_| ()))
        }
        TransferOperation::Download { download } => LocalTransferOutcome::Download(download.read()),
    })
}

/// Describe an issued local target without consuming it.
pub fn transfer_contract(authority: &str, path: &str) -> Option<LocalTransferContract> {
    if !authority.eq_ignore_ascii_case(LOCAL_TRANSFER_AUTHORITY) {
        return None;
    }
    let (kind, token) = parse_target(path)?;
    let mut registry = registry().lock().ok()?;
    remove_expired(&mut registry, Instant::now());
    match (&registry.by_token.get(token)?.operation, kind) {
        (TransferOperation::Upload(upload), "upload") => Some(LocalTransferContract::Upload {
            transfer_size: upload.transfer_size,
        }),
        (TransferOperation::Download { .. }, "download") => Some(LocalTransferContract::Download),
        _ => None,
    }
}

pub fn commit_upload(token: &str) -> Result<StagedFile, BackendError> {
    let issued = {
        let mut registry = registry()
            .lock()
            .map_err(|_| permanent("local transfer registry is poisoned"))?;
        remove_expired(&mut registry, Instant::now());
        let issued = registry
            .by_token
            .remove(token)
            .ok_or_else(|| permanent("local upload target is unknown"))?;
        registry.order.retain(|queued| queued != token);
        issued
    };
    let TransferOperation::Upload(upload) = issued.operation else {
        return Err(permanent("local transfer target is not an upload"));
    };
    let result = upload
        .result
        .lock()
        .map_err(|_| permanent("local upload result is poisoned"))?
        .clone()
        .ok_or_else(|| permanent("local upload transfer has not completed"))?;
    result
}

fn complete_upload_body(upload: &UploadTransfer, body: &[u8]) -> Result<StagedFile, BackendError> {
    if body.len() as u64 != upload.transfer_size {
        return Err(permanent(
            "local upload transfer size does not match declaration",
        ));
    }
    if upload.metadata.raw_size > crate::store::MAX_SAVE_FILE_BYTES {
        return Err(permanent("local cloud file exceeds the supported size"));
    }
    if upload.transfer_size == upload.metadata.raw_size {
        upload
            .store
            .stage_file(&upload.operation, &upload.path, body, &upload.metadata)
    } else {
        let raw = decode_steam_zip(body, upload.metadata.raw_size)?;
        upload
            .store
            .stage_file(&upload.operation, &upload.path, &raw, &upload.metadata)
    }
}

fn decode_steam_zip(body: &[u8], raw_size: u64) -> Result<Vec<u8>, BackendError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(body))
        .map_err(|error| permanent(format!("invalid Steam upload ZIP: {error}")))?;
    if archive.len() != 1 {
        return Err(permanent("Steam upload ZIP must contain one entry"));
    }
    let entry = archive
        .by_index(0)
        .map_err(|error| permanent(format!("invalid Steam upload ZIP entry: {error}")))?;
    if entry.name() != "z" || !entry.is_file() || entry.size() != raw_size {
        return Err(permanent(
            "Steam upload ZIP entry does not match its declaration",
        ));
    }
    let capacity = usize::try_from(raw_size)
        .map_err(|_| permanent("local cloud file is too large for this process"))?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(capacity)
        .map_err(|_| permanent("local cloud file is too large for this process"))?;
    entry
        .take(raw_size.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|error| permanent(format!("failed to read Steam upload ZIP: {error}")))?;
    if raw.len() as u64 != raw_size {
        return Err(permanent("Steam upload ZIP expanded to the wrong size"));
    }
    Ok(raw)
}

fn target(kind: &str, token: &str) -> HttpTarget {
    HttpTarget {
        host: LOCAL_TRANSFER_AUTHORITY.into(),
        path: format!("/v1/{kind}/{token}"),
        https: false,
        headers: Vec::new(),
    }
}

fn parse_target(path: &str) -> Option<(&str, &str)> {
    let path = path.split('?').next()?;
    let mut parts = path.trim_start_matches('/').split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("v1"), Some(kind @ ("upload" | "download")), Some(token), None)
            if !token.is_empty() =>
        {
            Some((kind, token))
        }
        _ => None,
    }
}

fn insert(issued: IssuedTransfer) -> Result<(), BackendError> {
    let mut registry = registry()
        .lock()
        .map_err(|_| permanent("local transfer registry is poisoned"))?;
    remove_expired(&mut registry, Instant::now());
    if registry.by_token.len() >= TRANSFER_CAPACITY {
        return Err(BackendError::new(
            "local transfer registry capacity is exhausted",
            true,
        ));
    }
    registry.order.push_back(issued.token.clone());
    registry.by_token.insert(issued.token.clone(), issued);
    Ok(())
}

fn remove_expired(registry: &mut TransferRegistry, now: Instant) {
    while registry
        .order
        .front()
        .and_then(|token| registry.by_token.get(token))
        .is_some_and(|issued| issued.expires_at <= now)
    {
        if let Some(token) = registry.order.pop_front() {
            registry.by_token.remove(&token);
        }
    }
}

fn registry() -> &'static Mutex<TransferRegistry> {
    static REGISTRY: OnceLock<Mutex<TransferRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(TransferRegistry::default()))
}

/// The token is the only thing that ties a request to its transfer.
fn next_token() -> Result<String, BackendError> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| BackendError::new("no random bytes for a local transfer token", true))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn permanent(message: impl Into<String>) -> BackendError {
    BackendError::new(message, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha1::{Digest, Sha1};
    use vapor_forge_cloud_core::CloudFileStore;

    fn metadata(contents: &[u8]) -> FileMetadata {
        FileMetadata {
            sha1: format!("{:x}", Sha1::digest(contents)),
            raw_size: contents.len() as u64,
            mtime: 10,
            platforms_to_sync: u32::MAX,
        }
    }

    #[test]
    fn upload_and_download_are_completed_without_network_io() {
        let temporary = tempfile::tempdir().unwrap();
        let store = FolderStore::open_account(temporary.path(), 76_561_198_000_000_001).unwrap();
        let contents = b"in-process save";
        let operation = store.begin_operation(480, &[], None).unwrap();
        let (token, target) = issue_upload(
            store.clone(),
            operation.clone(),
            "save.dat".into(),
            contents.len() as u64,
            metadata(contents),
        )
        .unwrap();
        let expected_upload = LocalTransferContract::Upload {
            transfer_size: contents.len() as u64,
        };
        assert_eq!(
            transfer_contract(&target.host, &target.path),
            Some(expected_upload)
        );
        assert_eq!(
            transfer_contract(&target.host, &target.path),
            Some(expected_upload),
            "probing a transfer contract must not consume it"
        );
        let Some(LocalTransferOutcome::Upload(result)) =
            intercept_transfer(&target.host, &target.path, contents)
        else {
            panic!("upload was not intercepted");
        };
        result.unwrap();
        let staged = commit_upload(&token).unwrap();
        assert_eq!(transfer_contract(&target.host, &target.path), None);
        let identity = crate::CommitIdentity {
            client_id: 7,
            machine_name: "deck".into(),
        };
        store
            .commit_operation(
                &operation,
                &[staged],
                &std::collections::BTreeSet::new(),
                &identity,
            )
            .unwrap();

        let (_, target) = issue_download(store.clone(), 480, "save.dat".into()).unwrap();
        assert_eq!(
            transfer_contract(&target.host, &target.path),
            Some(LocalTransferContract::Download)
        );

        let replacement = b"new save";
        let heads = store.view(480).unwrap().head_ids();
        let operation = store.begin_operation(480, &heads, None).unwrap();
        let staged = store
            .stage_file(&operation, "save.dat", replacement, &metadata(replacement))
            .unwrap();
        store
            .commit_operation(
                &operation,
                &[staged],
                &std::collections::BTreeSet::new(),
                &identity,
            )
            .unwrap();
        let report = store.inspect_gc(480).unwrap();
        let plan = store.prepare_gc_sweep(&report).unwrap().unwrap();
        let sweep = store.apply_gc_sweep(plan).unwrap().unwrap();
        store.finalize_gc_sweep(sweep).unwrap();

        let Some(LocalTransferOutcome::Download(result)) =
            intercept_transfer(&target.host, &target.path, &[])
        else {
            panic!("download was not intercepted");
        };
        assert_eq!(transfer_contract(&target.host, &target.path), None);
        assert_eq!(result.unwrap(), contents);
        assert_eq!(store.changes_since(480, 0).unwrap().files.len(), 1);
    }
}
