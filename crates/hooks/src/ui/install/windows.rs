//! SteamUI.dll library and reverse bridge hooks. Targets come from
//! [`vapor_forge_patterns::win_targets::Analysis::resolve_steamui`].

use core::ffi::c_void;

use tracing::{error, info, warn};
use vapor_forge_patterns::msvc_vtable::PeImage;
use vapor_forge_patterns::win_targets::{Analysis, SteamUiTargets};

use super::{CodeRegion, RepeatedFieldAddFn, RepeatedFieldReserveFn};

/// Locate and install the SteamUI.dll hooks. `Err` carries the reason no hook
/// could be attempted.
pub(crate) fn install() -> Result<bool, &'static str> {
    let module =
        crate::platform::LoadedModule::open(c"steamui.dll").ok_or("steamui.dll is not loaded")?;
    let base = module.base();
    let bytes = module.image().ok_or("steamui.dll headers are unreadable")?;
    let image = PeImage::from_mapped(bytes, base as u64).map_err(|error| {
        error!(%error, "steamui: SteamUI.dll headers are unreadable");
        "steamui.dll headers are unreadable"
    })?;
    let text = image
        .section(".text")
        .copied()
        .ok_or("steamui.dll has no code section")?;
    let code = CodeRegion {
        base: base + text.rva as usize,
        bytes: bytes
            .get(text.rva as usize..(text.rva + text.virtual_size) as usize)
            .ok_or("steamui.dll code section is outside the image")?,
    };
    let targets = {
        let analysis = Analysis::new(&image).map_err(|error| {
            error!(%error, "steamui: SteamUI.dll targets did not resolve");
            "steamui hook targets did not resolve"
        })?;
        let overrides = crate::client::install::windows_hotfix::overrides("steamui", &analysis);
        analysis.resolve_steamui(&overrides)
    };
    report_targets(&targets);

    let absolute = |rva: &Result<u32, String>| rva.as_ref().map_or(0, |rva| base + *rva as usize);
    let hook_addrs = [
        absolute(&targets.run_frame),
        absolute(&targets.fill_in_app_overview),
        absolute(&targets.build_complete),
        absolute(&targets.get_app_by_id),
        absolute(&targets.mark_app_change),
        absolute(&targets.is_visible_in_games_list),
    ];
    let all_found = hook_addrs.iter().all(|&addr| addr != 0) && targets.repeated_field.is_ok();
    let repeated_field_add = targets.repeated_field.as_ref().ok().map(|field| {
        let add = base + field.add as usize;
        let reserve = base + field.reserve as usize;
        // SAFETY: both RVAs passed the RepeatedField<uint32> shape check, whose
        // Add takes (this, const uint32*) and whose Reserve takes (this, int).
        let (add_fn, reserve_fn) = unsafe {
            (
                std::mem::transmute::<usize, RepeatedFieldAddFn>(add),
                std::mem::transmute::<usize, RepeatedFieldReserveFn>(reserve),
            )
        };
        // SAFETY: the batch worker writes the resolver slots once, before any
        // hook that reads them is installed.
        unsafe {
            std::ptr::addr_of_mut!(super::REPEATED_FIELD_ADD).write(Some(add_fn));
            std::ptr::addr_of_mut!(super::REPEATED_FIELD_RESERVE).write(Some(reserve_fn));
        }
        add
    });
    let window = targets.html_window.as_ref().ok().map(|window| {
        crate::ui::toast_bridge::html_window::set_execute_javascript(
            base + window.execute_javascript as usize,
        );
        // SAFETY: both RVAs are the calls SteamUI makes to allocate a JS
        // method binding and that its handler destructor makes to free one.
        let allocator = unsafe {
            crate::ui::reverse_bridge::BindingAllocator {
                new: std::mem::transmute::<usize, unsafe extern "C" fn(usize) -> *mut c_void>(
                    base + window.operator_new as usize,
                ),
                delete: std::mem::transmute::<usize, unsafe extern "C" fn(*mut c_void, usize)>(
                    base + window.operator_delete as usize,
                ),
            }
        };
        let lifecycle = (
            base + window.register_js_method as usize,
            base + window.destructor as usize,
        );
        (lifecycle, allocator)
    });
    Ok(super::install_resolved(
        &code,
        hook_addrs,
        repeated_field_add,
        all_found,
        || crate::ui::reverse_bridge::install_windows(&code, window),
    ))
}

fn report_targets(targets: &SteamUiTargets) {
    let report = |name: &str, value: &Result<u32, String>| match value {
        Ok(rva) => info!(
            target = name,
            rva = format_args!("0x{rva:x}"),
            "steamui: located"
        ),
        Err(error) => warn!(target = name, %error, "steamui: not located"),
    };
    report("CSteamUIAppController::RunFrame", &targets.run_frame);
    report(
        "CSteamUIAppController::FillInAppOverview",
        &targets.fill_in_app_overview,
    );
    report("BuildCompleteAppOverviewChange", &targets.build_complete);
    report("CSteamUIAppController::GetAppByID", &targets.get_app_by_id);
    report("CUpdateManager::MarkAppChange", &targets.mark_app_change);
    report(
        "CSteamApp::IsVisibleInGamesList",
        &targets.is_visible_in_games_list,
    );
    match &targets.repeated_field {
        Ok(field) => info!(
            add = format_args!("0x{:x}", field.add),
            reserve = format_args!("0x{:x}", field.reserve),
            "steamui: located RepeatedField<uint32>"
        ),
        Err(error) => warn!(%error, "steamui: RepeatedField<uint32> not located"),
    }
    match &targets.html_window {
        Ok(window) => info!(
            execute_javascript = format_args!("0x{:x}", window.execute_javascript),
            register_js_method = format_args!("0x{:x}", window.register_js_method),
            destructor = format_args!("0x{:x}", window.destructor),
            operator_new = format_args!("0x{:x}", window.operator_new),
            operator_delete = format_args!("0x{:x}", window.operator_delete),
            "steamui: located CHTMLWindow"
        ),
        Err(error) => warn!(%error, "steamui: CHTMLWindow not located"),
    }
}
