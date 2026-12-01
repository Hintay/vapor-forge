use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use tracing::{info, warn};

#[cfg(unix)]
const SOCK_FILE_NAME: &str = "debug.sock";
const MAX_COMMAND_LEN: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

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
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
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
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));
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
/// `VAPOR_FORGE_DEBUG_PORT` or a system-chosen port. The address is written to
/// `%LOCALAPPDATA%\\vapor-forge\\debug.addr`.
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
        if let Some(dir) = std::env::var_os("LOCALAPPDATA")
            .map(|dir| std::path::PathBuf::from(dir).join("vapor-forge"))
        {
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(dir.join("debug.addr"), &address);
        }
        let _ = SOCKET_PATH.set(address.clone());

        if let Err(e) = std::thread::Builder::new()
            .name("debug-api".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    match stream {
                        Ok(stream) => spawn_connection(stream),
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
fn spawn_connection(stream: std::net::TcpStream) {
    if let Err(e) = std::thread::Builder::new()
        .name("debug-api-conn".into())
        .spawn(move || {
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            match stream.try_clone() {
                Ok(reader) => serve_lines(reader, stream),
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
                if let Err(e) = std::thread::Builder::new()
                    .name("debug-api-conn".into())
                    .spawn(move || handle_connection(stream))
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
    serve_lines(reader_stream, stream);
}

/// Answer one command per line until the peer closes.
fn serve_lines(reader: impl Read, mut writer: impl Write) {
    let mut reader = BufReader::new(reader);
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                if line.len() > MAX_COMMAND_LEN {
                    let _ = writeln!(writer, "err command too long");
                    break;
                }
                let response = super::command::dispatch(line.trim_end_matches(['\r', '\n']));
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
