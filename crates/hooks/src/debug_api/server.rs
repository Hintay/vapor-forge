use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use tracing::{info, warn};

#[cfg(unix)]
const SOCK_FILE_NAME: &str = "debug.sock";
const MAX_COMMAND_LEN: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Connections served at once; each one holds a thread.
const MAX_CONNECTIONS: usize = 8;
#[cfg(windows)]
const TOKEN_BYTES: usize = 16;

static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

/// One of the `MAX_CONNECTIONS` places, given back on drop.
struct ConnectionSlot;

impl ConnectionSlot {
    fn take() -> Option<Self> {
        CONNECTIONS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_CONNECTIONS).then_some(count + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

static STARTED: OnceLock<()> = OnceLock::new();
static SOCKET_PATH: OnceLock<String> = OnceLock::new();

#[cfg(unix)]
pub fn start() {
    let _ = STARTED.get_or_init(|| {
        if !current_process_is_steam() {
            info!("debug-api: skipped outside steam process");
            return;
        }

        let Some(socket_path) = default_socket_path() else {
            warn!("debug-api: socket user is unknown (XDG_RUNTIME_DIR is not set)");
            return;
        };

        let Some(dir) = Path::new(&socket_path).parent() else {
            warn!("debug-api: socket path has no parent");
            return;
        };
        if let Err(e) = std::fs::create_dir_all(dir) {
            warn!(error = %e, path = %dir.display(), "debug-api: failed to create socket dir");
            return;
        }
        if let Err(error) = make_private_dir(dir) {
            warn!(%error, path = %dir.display(), "debug-api: socket dir is not private");
            return;
        }
        if !remove_stale_socket(&socket_path) {
            return;
        }

        let listener = match UnixListener::bind(&socket_path) {
            Ok(listener) => listener,
            Err(e) => {
                warn!(error = %e, path = %socket_path, "debug-api: failed to bind socket");
                return;
            }
        };
        if let Err(e) =
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        {
            warn!(error = %e, path = %socket_path, "debug-api: failed to restrict the socket");
            let _ = std::fs::remove_file(&socket_path);
            return;
        }
        let _ = SOCKET_PATH.set(socket_path.clone());

        if let Err(e) = std::thread::Builder::new()
            .name("debug-api".into())
            .spawn(move || accept_loop(listener))
        {
            warn!(error = %e, "debug-api: failed to spawn accept thread");
            return;
        }

        info!(path = %socket_path, "debug-api: listening");
    });
}

/// Windows has no Unix socket in std, so the debug API listens on loopback TCP:
/// `VAPOR_FORGE_DEBUG_PORT` or a system-chosen port. Any local program can
/// reach that port, a web page through a browser included, so a connection
/// starts with `auth <token>`. `%LOCALAPPDATA%\\vapor-forge\\debug.addr`, which
/// only this user reads, holds the address on its first line and the token on
/// its second.
#[cfg(windows)]
pub fn start() {
    let _ = STARTED.get_or_init(|| {
        if !current_process_is_steam() {
            info!("debug-api: skipped outside steam process");
            return;
        }
        let port = std::env::var("VAPOR_FORGE_DEBUG_PORT")
            .ok()
            .and_then(|port| port.parse::<u16>().ok())
            .unwrap_or(0);
        let listener = match std::net::TcpListener::bind(("127.0.0.1", port)) {
            Ok(listener) => listener,
            Err(e) => {
                warn!(error = %e, port, "debug-api: failed to bind loopback port");
                return;
            }
        };
        let address = match listener.local_addr() {
            Ok(address) => address.to_string(),
            Err(e) => {
                warn!(error = %e, "debug-api: failed to read the bound address");
                return;
            }
        };
        let mut token = [0u8; TOKEN_BYTES];
        if aws_lc_rs::rand::fill(&mut token).is_err() {
            warn!("debug-api: no random token available");
            return;
        }
        let token: String = token.iter().map(|byte| format!("{byte:02x}")).collect();
        let Some(dir) = std::env::var_os("LOCALAPPDATA")
            .map(|dir| std::path::PathBuf::from(dir).join("vapor-forge"))
        else {
            warn!("debug-api: LOCALAPPDATA is not set");
            return;
        };
        let _ = std::fs::create_dir_all(&dir);
        if let Err(e) = std::fs::write(dir.join("debug.addr"), format!("{address}\n{token}\n")) {
            warn!(error = %e, "debug-api: failed to write the address file");
            return;
        }
        let _ = SOCKET_PATH.set(address.clone());

        if let Err(e) = std::thread::Builder::new()
            .name("debug-api".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    match stream {
                        Ok(stream) => spawn_connection(stream, token.clone()),
                        Err(e) => warn!(error = %e, "debug-api: accept error"),
                    }
                }
            })
        {
            warn!(error = %e, "debug-api: failed to spawn accept thread");
            return;
        }

        info!(address = %address, "debug-api: listening");
    });
}

#[cfg(windows)]
fn spawn_connection(stream: std::net::TcpStream, token: String) {
    let Some(slot) = ConnectionSlot::take() else {
        return;
    };
    if let Err(e) = std::thread::Builder::new()
        .name("debug-api-conn".into())
        .spawn(move || {
            let _slot = slot;
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            match stream.try_clone() {
                Ok(reader) => serve_lines(reader, stream, Some(&token)),
                Err(e) => warn!(error = %e, "debug-api: clone failed"),
            }
        })
    {
        warn!(error = %e, "debug-api: failed to spawn connection thread");
    }
}

pub(crate) fn socket_path() -> Option<&'static str> {
    SOCKET_PATH.get().map(String::as_str)
}

#[cfg(unix)]
fn accept_loop(listener: UnixListener) {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let Some(slot) = ConnectionSlot::take() else {
                    continue;
                };
                if let Err(e) = std::thread::Builder::new()
                    .name("debug-api-conn".into())
                    .spawn(move || {
                        let _slot = slot;
                        handle_connection(stream)
                    })
                {
                    warn!(error = %e, "debug-api: failed to spawn connection thread");
                }
            }
            Err(e) => warn!(error = %e, "debug-api: accept error"),
        }
    }
}

#[cfg(unix)]
fn handle_connection(mut stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let reader_stream = match stream.try_clone() {
        Ok(stream) => stream,
        Err(e) => {
            let _ = writeln!(stream, "err clone failed: {e}");
            return;
        }
    };
    serve_lines(reader_stream, stream, None);
}

/// Answer one command per line until the peer closes. With a `token`, the
/// first line must be `auth <token>` and anything else ends the connection.
pub(super) fn serve_lines(reader: impl Read, mut writer: impl Write, token: Option<&str>) {
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    let mut authenticated = token.is_none();

    loop {
        line.clear();
        // One byte over the limit tells a long line from a full one.
        match (&mut reader)
            .take(MAX_COMMAND_LEN as u64 + 1)
            .read_line(&mut line)
        {
            Ok(0) => break,
            Ok(_) => {
                if line.len() > MAX_COMMAND_LEN {
                    let _ = writeln!(writer, "err command too long");
                    break;
                }
                let command = line.trim_end_matches(['\r', '\n']);
                if !authenticated {
                    let presented = command.strip_prefix("auth ").unwrap_or_default();
                    if !token.is_some_and(|token| same_bytes(presented, token)) {
                        break;
                    }
                    authenticated = true;
                    if writeln!(writer, "ok").is_err() {
                        break;
                    }
                    continue;
                }
                let response = super::command::dispatch(command);
                if writeln!(writer, "{response}").is_err() {
                    break;
                }
            }
            Err(e) => {
                let _ = writeln!(writer, "err read failed: {e}");
                break;
            }
        }
    }
}

/// Compare without stopping at the first difference.
fn same_bytes(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .fold(0, |difference, (a, b)| difference | (a ^ b))
            == 0
}

/// The socket directory sits in a shared place under a name anyone can
/// predict, so it has to be a directory of this user that nobody else can
/// enter, and not a link to one.
#[cfg(unix)]
fn make_private_dir(dir: &Path) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(dir).map_err(|error| error.to_string())?;
    if !metadata.file_type().is_dir() {
        return Err("not a directory".to_owned());
    }
    if metadata.uid() != crate::platform::user_id() {
        return Err("owned by another user".to_owned());
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())
}

#[cfg(unix)]
pub(crate) fn default_socket_path() -> Option<String> {
    if let Ok(path) = std::env::var("VAPOR_FORGE_DEBUG_SOCKET") {
        if !path.is_empty() {
            return Some(path);
        }
    }

    Some(format!(
        "/tmp/vapor-forge-{}/{SOCK_FILE_NAME}",
        socket_user()?
    ))
}

/// The user the socket directory is named after: the UID in
/// `XDG_RUNTIME_DIR` on Linux, which macOS does not set.
#[cfg(target_os = "linux")]
fn socket_user() -> Option<String> {
    let runtime_dir = std::env::var("XDG_RUNTIME_DIR").ok()?;
    runtime_dir
        .rsplit('/')
        .next()
        .filter(|part| !part.is_empty() && part.as_bytes().iter().all(|byte| byte.is_ascii_digit()))
        .map(str::to_owned)
}

#[cfg(target_os = "macos")]
fn socket_user() -> Option<String> {
    Some(crate::platform::user_id().to_string())
}

#[cfg(unix)]
fn remove_stale_socket(socket_path: &str) -> bool {
    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.file_type().is_socket() => match std::fs::remove_file(socket_path) {
            Ok(()) => true,
            Err(e) => {
                warn!(error = %e, path = %socket_path, "debug-api: failed to remove stale socket");
                false
            }
        },
        Ok(_) => {
            warn!(path = %socket_path, "debug-api: refusing to replace non-socket path");
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            warn!(error = %e, path = %socket_path, "debug-api: failed to stat socket path");
            false
        }
    }
}

#[cfg(windows)]
fn current_process_is_steam() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|exe| {
            exe.file_name()
                .map(|name| name.eq_ignore_ascii_case("steam.exe"))
        })
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn current_process_is_steam() -> bool {
    std::fs::read_to_string("/proc/self/comm")
        .map(|comm| comm.trim() == "steam")
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn current_process_is_steam() -> bool {
    std::env::current_exe()
        .ok()
        .is_some_and(|path| path.file_name().is_some_and(|name| name == "steam_osx"))
}

#[cfg(all(test, unix))]
pub(crate) fn debug_target_from_comm(comm: &str) -> Option<super::DebugTarget> {
    match comm.trim() {
        "steam" => Some(super::DebugTarget::SteamClient),
        "steamui" => Some(super::DebugTarget::SteamUi),
        _ => None,
    }
}
