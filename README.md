# Vapor Forge

Yet another mod for the Steam client, built with Rust. It runs inside the Linux Steam client, with beta support for Windows and macOS.

## Platforms

| Platform | Steam client | Status |
| --- | --- | --- |
| Linux | 32-bit and 64-bit native client | Supported |
| Linux | arm64 client | Beta |
| Windows | 64-bit client | Beta |
| macOS | Apple silicon (arm64) and Intel (x86_64) | Beta |

Beta platforms have every feature below except Proton injection, which is x86 Linux only. They have had less testing than Linux, so expect rough edges and report problems in [Issues](https://github.com/Hintay/vapor-forge/issues).

## Features

- SteamUI library management, purchase time stamps, and app removal
- Cloud save redirection and sync control
- Rich presence spoofing and app avatar override
- Per-game SteamID override for account-bound saves
- Achievement unlock, clear, and progress synchronization
- In-game toast notifications through CEF injection
- Proton/Wine per-game native library injection (Linux)
- Lua scripting and config hot-reload
- In-client updates from signed releases

## Install

### Linux

Run this as your normal user to download the latest release and install it:

```sh
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Hintay/vapor-forge/main/scripts/get.sh)" @ install
```

Add `--version v0.1.2` to install a specific release, or use `@ uninstall` to remove Vapor Forge. `@ help` lists the commands.

To install by hand instead, download `vapor-forge-<version>-linux.tar.gz` from [Releases](https://github.com/Hintay/vapor-forge/releases), extract it, and run the installer:

```sh
tar -xzf vapor-forge-<version>-linux.tar.gz
cd vapor-forge-<version>
./install.sh
```

Then restart Steam. On a Steam Deck, run these commands in Konsole in Desktop Mode, then reboot.

The installer only writes to your home directory, so it needs no root access and survives SteamOS updates. It:

- copies the libraries to `~/.local/share/vapor-forge/{i686,x86_64}/`, or to `aarch64/` on an arm64 machine
- adds a systemd user drop-in that sets `LD_AUDIT` for `steam-launcher.service` (Steam Deck Gaming Mode) and for `app-steam@autostart.service` (Steam started at login in a desktop session)
- if `~/.env.steam` exists (for example from the [Decky Env Editor](https://github.com/Hintay/decky-launcher-env) plugin), adds the libraries to its `LD_AUDIT` line, because that file overrides the drop-in. Other entries on the line are kept.
- writes `~/.local/share/applications/steam.desktop`, a copy of the system Steam launcher with `LD_AUDIT` added, so Steam started from the application menu loads Vapor Forge too. If another Steam mod already owns that file, the installer leaves it and writes `vapor-forge.desktop` instead. That entry loads only Vapor Forge; if the other launcher sets `LD_AUDIT`, the installer prints the entries it left out so you can add one back yourself if you know it is safe.

To update by hand, run the install command again, or `./install.sh` from a newer release. `@ uninstall` or `./install.sh uninstall` removes the libraries, the drop-ins, and the launcher, and keeps your configuration in `~/.config/vapor-forge/`. The installer covers the native Steam client; Flatpak Steam is not supported.

#### Manual setup

Vapor Forge loads through the `LD_AUDIT` mechanism. List both libraries: the dynamic loader skips the one whose architecture does not match the process, so the same value works for the 32-bit and the 64-bit Steam client.

```sh
LD_AUDIT=/path/to/i686/libvapor_forge.so:/path/to/x86_64/libvapor_forge.so steam
```

Local builds place the libraries in `target/{i686,x86_64}-unknown-linux-gnu/{debug,release}/`. The 64-bit Proton helper `libvapor_forge_proton_inject.so` is looked up next to the loaded library, then in `/usr/lib` and `/usr/lib64`. Releases ship it in both architecture directories. If you keep it elsewhere, set `[library_inject] helper_path`.

### Windows (beta)

Exit Steam, then run this in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Hintay/vapor-forge/main/scripts/get.ps1 | iex
```

It finds Steam through the registry and puts `version.dll` next to `steam.exe`. Start Steam as usual afterwards. To pass a command or option, such as `uninstall`, `-Version v0.1.2`, or `-SteamPath D:\Steam` when Steam is elsewhere, run the script this way:

```powershell
iex "& { $(irm https://raw.githubusercontent.com/Hintay/vapor-forge/main/scripts/get.ps1) } uninstall"
```

Vapor Forge does not run alongside other Steam mods. If it finds another Steam mod's loader in the Steam folder, it lists the files and asks before moving them to `vapor-forge-backup` in the Steam folder; it does not replace or remove a `version.dll` that another tool installed. If writing to the Steam folder is denied, run PowerShell as administrator.

To install by hand instead, download `vapor-forge-<version>-windows-x64.zip` from [Releases](https://github.com/Hintay/vapor-forge/releases), exit Steam, and copy `version.dll` into the Steam folder (by default `C:\Program Files (x86)\Steam`). To uninstall by hand, exit Steam and delete `version.dll`. Your configuration in `%APPDATA%\vapor-forge\` is kept either way.

### macOS (beta)

Requires macOS 12 or later on Apple silicon or Intel, and Steam installed and started at least once. Run the same command as on Linux:

```sh
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Hintay/vapor-forge/main/scripts/get.sh)" @ install
```

It installs `Vapor Forge Steam.app` to `~/Applications`, or updates the copy in `/Applications` if you put it there. Add `--login-item` to also start Steam with Vapor Forge at login (macOS 13 or later); keep Steam's own "Run Steam when my computer starts" off. `@ uninstall` removes the app and its login item.

From now on, quit Steam and start it from `Vapor Forge Steam.app`, not from Steam's own app, which cannot load Vapor Forge. Opening the app once also makes it the handler for `steam://` links, and it keeps Vapor Forge loaded when Steam restarts itself after an update. The launcher writes its log to `~/Library/Logs/VaporForgeSteam.log`. Your configuration in `~/.config/vapor-forge/` is kept on uninstall.

To install by hand instead, download `vapor-forge-<version>-macos.zip` from [Releases](https://github.com/Hintay/vapor-forge/releases), extract it, and move `Vapor Forge Steam.app` to `~/Applications` or `/Applications`. A browser download is quarantined and the app is not notarized, so the first time you open it macOS blocks it: open System Settings, Privacy & Security, and choose Open Anyway. The login item can then be set with:

```sh
~/Applications/Vapor\ Forge\ Steam.app/Contents/MacOS/VaporForgeSteam --login-item on
```

### Updates

When a newer release is published, Vapor Forge announces it with a Steam notification at startup. Clicking it downloads the release, checks it against the signed release manifest, and replaces the installed files, which take effect after a Steam restart. `[toast] update = false` turns this off, and `[toast] update_channel = "prerelease"` also offers pre-releases.

To update from a release before 0.3.0, run the install command for your platform again, as for a new install.

## Configuration

Configuration lives in `~/.config/vapor-forge/` on Linux and macOS and in `%APPDATA%\vapor-forge\` on Windows:

```
vapor-forge/
  config.toml               # main configuration
  targets.*.toml            # managed hotfix candidates and active caches
  scripts/                  # user Lua scripts
  cache/                    # ticket and session cache
```

`config.toml` is optional. If no config exists, Vapor Forge creates a starter file from `res/config.default.toml` with recommended defaults and commented examples. Existing files are never rewritten by the runtime. Defaults are applied for every missing field, unknown fields (such as a renamed option) are skipped with a warning in the log, and changes are picked up automatically through hot-reload. The `vapor-forge-config-check` tool can preview template updates explicitly.

See `res/config.default.toml` for the full generated template and commented examples.

`runtime.targets_url` configures an optional HTTPS hotfix source. The URL must contain `{platform}` (`linux`, `macos` or `windows`) and `{arch}` (`x86`, `x86_64` or `arm64`) placeholders and may contain `{family}`. The default serves the per-platform files in `res/targets/`, named `{platform}-{arch}.toml`. A hotfix has the form of those files and may name any target they declare; each entry replaces the shipped entry of its target, with a byte `pattern` or a `locate` recipe where the target is a function address, or with the same decoder and other inputs where a decoder yields the target. An entry may also set `check = { … }`, the layout offsets, sizes, constants, thresholds and scan windows its target's check reads in place of the built-in values; it cannot change what the check requires, and an entry without it uses the built-in values. The shipped table with the hotfix entries in place must still check as a whole, and a hotfix without entries withdraws earlier ones. A downloaded candidate becomes active for a module only after every target it changes in that module resolves in the live Steam binary and passes its semantic check, during a later hook installation, normally on the next Steam start. Source changes made after SteamClient hooks are installed also take effect on the next Steam start. Clearing the URL stops downloads and candidate promotion; it does not remove or disable an active cache, which is revalidated before every use.

### Cumulus cloud saves

Select the Cumulus backend and configure its origin and device bearer token. Owned apps remain on Steam's normal cloud path.

```toml
[cloud]
backend = "cumulus"

[cloud.cumulus]
server_url = "https://cloud.example.com"
token = "device-bearer-token"
timeout_connect_ms = 5000
timeout_ms = 15000
```

The token is sent to Cumulus by both the metadata adapter and Steam's HTTP byte transfers. Use HTTPS outside a trusted private network.

`IClientRemoteStorage` is used only to keep Steam's per-app cloud enable gate open. Save synchronization is handled separately by intercepting the Steam client's decoded `Cloud.*#1` service RPCs on the CM connection; game-facing `FileRead`/`FileWrite` calls are not redirected.

### Lua scripting

Lua 5.4 scripts can register apps, set avatars, provide stat donors, and more. Scripts are loaded from (in priority order):

1. `{Steam}/config/lua/`
2. `scripts/` in the configuration directory
3. Paths listed in `[scripting].paths`

## Build

- **Rust** 1.88+ (MSRV), toolchain **1.96.0** pinned in `rust-toolchain.toml`; `rustup` installs it and the targets automatically on first build.

### Linux

- **Targets:** `i686-unknown-linux-gnu` and `x86_64-unknown-linux-gnu`
- **i686 linker:** `gcc` with 32-bit libc headers (`-m32`)
- **x86_64 Linux linker:** `x86_64-linux-gnu-gcc` when cross-building from a non-Linux host
- **Binary runtime:** glibc 2.17 or newer

```sh
cargo build-main            # 32-bit main library  (libvapor_forge.so)
cargo build-main64          # 64-bit main library  (libvapor_forge.so)
cargo build-inject          # 64-bit Proton helper (libvapor_forge_proton_inject.so)

cargo build-main-release    # release variants
cargo build-main64-release
cargo build-inject-release
```

Published artifacts are cross-linked with Zig against glibc 2.17. Local builds using the commands above inherit the host system's glibc baseline.

### Windows

Build on Windows with the MSVC toolchain. The output is `target/x86_64-pc-windows-msvc/release/version.dll`.

```sh
cargo build --release -p vapor-forge-win-loader --target x86_64-pc-windows-msvc
```

### macOS

Build with the Xcode command line tools and both Rust targets (`rustup target add aarch64-apple-darwin x86_64-apple-darwin`). The script joins the two builds into one universal library and packages it into `target/macos/Vapor Forge Steam.app`; `--install` also copies the app to `~/Applications`.

```sh
cargo build --release -p vapor-forge-audit-loader --target aarch64-apple-darwin
cargo build --release -p vapor-forge-audit-loader --target x86_64-apple-darwin
scripts/macos-build-launcher.sh --install
```

## Check

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## License

AGPL-3.0-only
