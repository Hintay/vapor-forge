//! SteamUI.dll library hooks. Targets come from
//! [`vapor_forge_patterns::win_targets::resolve_steamui`]; the reverse bridge
//! is not located on Windows, so the conflict UI stays off.

use tracing::{error, info, warn};
use vapor_forge_patterns::msvc_vtable::PeImage;
use vapor_forge_patterns::win_targets::{self, SteamUiTargets};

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
    let targets = win_targets::resolve_steamui(&image).map_err(|error| {
        error!(%error, "steamui: SteamUI.dll targets did not resolve");
        "steamui hook targets did not resolve"
    })?;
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
    Ok(super::install_resolved(
        &code,
        hook_addrs,
        repeated_field_add,
        all_found,
        Vec::new,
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
}
