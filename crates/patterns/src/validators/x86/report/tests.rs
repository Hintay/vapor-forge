use std::collections::BTreeSet;

use super::*;
use crate::elf::ElfClass;
use crate::registry::{parse_toml_patterns, PatternArchitecture, EMBEDDED_X86, EMBEDDED_X86_64};
use crate::scan::{resolve_entry_group_with, CodeView, PatternRef};
use crate::validators::{has_live_validator, validate_live_pattern};

fn validate(
    module: &str,
    arch: SemanticArch,
    name: &str,
    code: &[u8],
    offset: usize,
) -> Option<&'static str> {
    checks(module, arch)
        .iter()
        .find(|check| check.name == name)
        .expect("validator is registered")
        .validate(code, offset)
}

#[test]
fn spawn_environment_validator_checks_frameless_output_arguments() {
    for output_offset in [0x3230, 0x3228] {
        let mut code = [0xcc; 0x240];
        place_asm64(&mut code, 0, |a| {
            a.mov(rax, qword_ptr(rsp + output_offset))?;
            a.mov(r14, qword_ptr(rsp + 0x3238))?;
            a.mov(qword_ptr(rsp + 0x28), rsi)?;
            a.mov(qword_ptr(rsp + 0x20), rcx)?;
            a.mov(byte_ptr(rsp + 0x21E0), 0)?;
            a.mov(r8d, 0x2f)?;
            a.mov(esi, 0x1000)?;
            a.mov(edx, -1)?;
            a.call(0x1000u64)
        });
        assert_eq!(
            validate(
                "steamclient",
                SemanticArch::X86_64,
                "CUser::BuildSpawnEnvBlock",
                &code,
                0
            )
            .is_some(),
            output_offset == 0x3230
        );
    }
}

fn place_asm32(
    code: &mut [u8],
    offset: usize,
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) {
    let mut asm = CodeAssembler::new(32).expect("32-bit assembler should initialize");
    build(&mut asm).expect("test assembly should encode");
    let bytes = asm.assemble(0).expect("test assembly should assemble");
    code[offset..offset + bytes.len()].copy_from_slice(&bytes);
}

fn place_asm64(
    code: &mut [u8],
    offset: usize,
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) {
    let mut asm = CodeAssembler::new(64).expect("64-bit assembler should initialize");
    build(&mut asm).expect("test assembly should encode");
    let bytes = asm.assemble(0).expect("test assembly should assemble");
    code[offset..offset + bytes.len()].copy_from_slice(&bytes);
}

/// The i686 header and body streaming consumers for one handler slot.
fn place_http_download_consumer32(code: &mut [u8], offset: usize) {
    place_asm32(code, offset, |a| {
        a.mov(eax, dword_ptr(edx + 0x50))?;
        a.mov(eax, dword_ptr(eax + 0x94))?;
        a.test(eax, eax)?;
        a.mov(ebx, dword_ptr(edx + 0x54))?;
        a.mov(ecx, dword_ptr(eax))?;
        a.push(dword_ptr(ebx + 0x38))?;
        a.push(edx)?;
        a.push(eax)?;
        a.call(dword_ptr(ecx + 0x18))?;
        a.ret()?;
        a.mov(eax, dword_ptr(edx + 0x50))?;
        a.mov(eax, dword_ptr(eax + 0x94))?;
        a.test(eax, eax)?;
        a.mov(ecx, dword_ptr(eax))?;
        a.push(dword_ptr(ebp - 0x4c))?;
        a.push(edx)?;
        a.push(eax)?;
        a.call(dword_ptr(ecx + 0x1c))?;
        a.ret()
    });
}

/// The x86_64 header and body streaming consumers and the request
/// constructor that clears the matching tail, as `http::decode_request64`
/// requires them.
fn place_http_download_consumer64(code: &mut [u8], offset: usize) {
    place_asm64(code, offset, |a| {
        let mut buffer_ctor = a.create_label();
        let mut string_ctor = a.create_label();
        a.mov(rax, qword_ptr(rsi + 0x68))?;
        a.mov(rdi, qword_ptr(rax + 0xe0))?;
        a.test(rdi, rdi)?;
        a.mov(rax, qword_ptr(rsi + 0x70))?;
        a.mov(rdx, qword_ptr(rax + 0x50))?;
        a.mov(rax, qword_ptr(rdi))?;
        a.call(qword_ptr(rax + 0x30))?;
        a.ret()?;
        a.mov(rax, qword_ptr(rsi + 0x68))?;
        a.mov(rdi, qword_ptr(rax + 0xe0))?;
        a.test(rdi, rdi)?;
        a.mov(rax, qword_ptr(rdi))?;
        a.mov(rdx, rbx)?;
        a.call(qword_ptr(rax + 0x38))?;
        a.ret()?;
        a.lea(r13, ptr(rbx + 0x98))?;
        a.pxor(xmm0, xmm0)?;
        a.mov(rdi, r13)?;
        a.movups(xmmword_ptr(rbx + 0x80), xmm0)?;
        a.call(buffer_ctor)?;
        a.lea(rdi, ptr(rbx + 0x88))?;
        a.call(string_ctor)?;
        a.ret()?;
        a.set_label(&mut buffer_ctor)?;
        a.mov(qword_ptr(rdi), 0)?;
        a.movups(xmmword_ptr(rdi + 8), xmm0)?;
        a.ret()?;
        a.set_label(&mut string_ctor)?;
        a.ret()
    });
}

fn missing_semantic_validations(toml: &str, arch: SemanticArch) -> Vec<String> {
    let mut entries = BTreeSet::new();
    for (name, entry) in parse_toml_patterns(toml).expect("patterns should parse") {
        entries.insert((entry.module, name));
    }

    entries
        .into_iter()
        .filter_map(|(module, name)| {
            (!has_live(&module, arch, &name)).then(|| format!("{module}::{name}"))
        })
        .collect()
}

#[test]
fn x86_patterns_have_semantic_validation() {
    let missing = missing_semantic_validations(
        include_str!("../../../../../../res/targets/linux-x86.toml"),
        SemanticArch::X86,
    );
    assert!(
        missing.is_empty(),
        "missing semantic validation: {missing:?}"
    );
}

#[test]
fn x86_64_patterns_have_semantic_validation() {
    let missing = missing_semantic_validations(
        include_str!("../../../../../../res/targets/linux-x86_64.toml"),
        SemanticArch::X86_64,
    );
    assert!(
        missing.is_empty(),
        "missing semantic validation: {missing:?}"
    );
}

#[test]
fn validates_http_request_job_start32_cdecl_shape() {
    let mut code = vec![0x90; 0x300];
    let start = 0x20;
    place_asm32(&mut code, start + 0x10, |a| {
        a.mov(ebx, dword_ptr(ebp + 0x14))?;
        a.mov(eax, dword_ptr(ebp + 0x0C))?;
        a.mov(edx, dword_ptr(ebp + 0x10))?;
        a.mov(edi, dword_ptr(ebp + 0x08))
    });
    place_asm32(&mut code, start + 0x30, |a| {
        a.add(dword_ptr(edi + 0x38), 1)?;
        a.adc(dword_ptr(edi + 0x3C), 0)?;
        a.mov(eax, dword_ptr(eax + 0x60))
    });
    place_asm32(&mut code, start + 0x50, |a| a.or(byte_ptr(edx + 0x46), al));
    place_http_download_consumer32(&mut code, 0x220);

    assert!(http_request_job_start32_evidence(&code, start)
        .is_some_and(|evidence| evidence.is_complete()));

    let incomplete = &code[..start + 0x50];
    assert!(http_request_job_start32_evidence(incomplete, start)
        .is_some_and(|evidence| !evidence.is_complete()));
}

#[test]
fn validates_http_request_job_start32_steamrt_shape() {
    let mut code = vec![0x90; 0x300];
    let start = 0x20;
    place_asm32(&mut code, start + 0x10, |a| {
        a.mov(eax, dword_ptr(ebp + 0x10))?;
        a.mov(edi, dword_ptr(ebp + 0x08))?;
        a.mov(ebx, dword_ptr(ebp + 0x0C))?;
        a.mov(eax, dword_ptr(ebp + 0x14))
    });
    place_asm32(&mut code, start + 0x30, |a| {
        a.movq(xmm0, qword_ptr(edi + 0x38))?;
        a.movdqa(xmm1, xmmword_ptr(esi + 0x1234))?;
        a.paddq(xmm0, xmm1)?;
        a.movq(qword_ptr(edi + 0x38), xmm0)?;
        a.mov(eax, dword_ptr(ebx + 0x60))
    });
    place_asm32(&mut code, start + 0x50, |a| a.or(byte_ptr(ecx + 0x46), al));
    place_http_download_consumer32(&mut code, 0x220);

    assert!(http_request_job_start32_evidence(&code, start)
        .is_some_and(|evidence| evidence.is_complete()));
}

#[test]
fn http_consumer32_accepts_inline_headers_but_requires_the_same_handle() {
    let consumers = |response_handle| {
        let mut code = vec![0x90; 0x100];
        place_asm32(&mut code, 0, |a| {
            a.mov(eax, dword_ptr(edx + 0x50))?;
            a.mov(eax, dword_ptr(eax + 0xa0))?;
            a.mov(edi, dword_ptr(response_handle + 0x54))?;
            a.mov(ebx, dword_ptr(eax))?;
            a.lea(ecx, dword_ptr(edi + 0x38))?;
            a.push(ecx)?;
            a.push(edx)?;
            a.push(eax)?;
            a.call(dword_ptr(ebx + 0x18))?;
            a.ret()?;
            a.mov(eax, dword_ptr(edx + 0x50))?;
            a.mov(eax, dword_ptr(eax + 0xa0))?;
            a.mov(ecx, dword_ptr(eax))?;
            a.push(dword_ptr(ebp - 0x4c))?;
            a.push(edx)?;
            a.push(eax)?;
            a.call(dword_ptr(ecx + 0x1c))
        });
        code
    };
    assert_eq!(
        vapor_forge_patterns::http::decode_request32(&consumers(edx))
            .map(|layout| layout.download_handler),
        Ok(0xa0)
    );
    assert!(vapor_forge_patterns::http::decode_request32(&consumers(esi)).is_err());
}

#[test]
fn package_tree32_requires_linked_root_and_nodes() {
    let mut code = vec![0x90; 0x80];
    place_asm32(&mut code, 0, |a| {
        a.mov(eax, dword_ptr(edx + 0xfc8))?;
        a.cmp(eax, -1)?;
        a.je(0x60)?;
        a.mov(edi, dword_ptr(edx + 0xfdc))
    });
    assert!(has_x86_package_tree_lookup(&code));

    place_asm32(&mut code, 11, |a| a.mov(edi, dword_ptr(esi + 0xfdc)));
    assert!(!has_x86_package_tree_lookup(&code));
}

#[test]
fn diagnostic_flag32_tracks_the_loaded_pointer_until_its_test() {
    let mut code = vec![0x90; 0x80];
    place_asm32(&mut code, 0, |a| {
        a.mov(eax, dword_ptr(eax + 0xc44))?;
        a.mov(eax, dword_ptr(eax))?;
        a.test(esi, esi)?;
        a.sete(cl)?;
        a.test(eax, eax)
    });
    assert!(has_x86_diagnostic_flag_read(&code));

    place_asm32(&mut code, 8, |a| a.xor(eax, eax));
    assert!(!has_x86_diagnostic_flag_read(&code));
}

/// An i686 `CNetPacket::Alloc` body: lock the pool, fetch the allocator
/// either through a call or from a GOT-relative global, allocate and
/// construct. Addresses and immediates are placeholders.
fn packet_allocator32(allocator_from_global: bool, size: i32) -> Vec<u8> {
    let mut a = CodeAssembler::new(32).unwrap();
    let mut pc_thunk = a.create_label();
    let mut lock = a.create_label();
    let mut allocator = a.create_label();
    let mut construct = a.create_label();
    a.push(esi).unwrap();
    a.push(ebx).unwrap();
    a.call(pc_thunk).unwrap();
    a.add(ebx, 0x10_0000).unwrap();
    a.sub(esp, 0x10).unwrap();
    a.lea(eax, ptr(ebx + 0x2000)).unwrap();
    a.push(eax).unwrap();
    a.call(lock).unwrap();
    if allocator_from_global {
        a.mov(eax, dword_ptr(ebx + 0x800)).unwrap();
        a.pop(edx).unwrap();
        a.pop(ecx).unwrap();
        a.mov(eax, dword_ptr(eax)).unwrap();
        a.lea(ecx, ptr(ebx - 0x3000)).unwrap();
    } else {
        a.add(esp, 0x10).unwrap();
        a.call(allocator).unwrap();
        a.lea(ecx, ptr(ebx - 0x3000)).unwrap();
        a.sub(esp, 8).unwrap();
    }
    a.mov(edx, dword_ptr(eax)).unwrap();
    a.push(1).unwrap();
    a.push(0).unwrap();
    a.push(0x400).unwrap();
    a.push(ecx).unwrap();
    a.push(size).unwrap();
    a.push(eax).unwrap();
    a.call(dword_ptr(edx + 0x14)).unwrap();
    a.add(esp, 0x14).unwrap();
    a.push(eax).unwrap();
    a.mov(esi, eax).unwrap();
    a.call(construct).unwrap();
    a.add(esp, 0x14).unwrap();
    a.mov(eax, esi).unwrap();
    a.pop(ebx).unwrap();
    a.pop(esi).unwrap();
    a.ret().unwrap();
    for label in [&mut pc_thunk, &mut lock, &mut allocator, &mut construct] {
        a.set_label(label).unwrap();
        a.ret().unwrap();
    }
    a.assemble(0).unwrap()
}

#[test]
fn packet_allocator32_matches_both_allocator_lookup_forms() {
    let patterns =
        parse_toml_patterns(include_str!("../../../../../../res/targets/linux-x86.toml")).unwrap();
    let entry = patterns
        .iter()
        .find(|(name, _)| name == "CNetPacket::Alloc")
        .unwrap();
    for (from_global, size) in [(false, 0x20), (true, 0x3c)] {
        let mut code = vec![0x90; 0x20];
        code.extend(packet_allocator32(from_global, size));
        // The allocator is the function starting at 0x20.
        let view = CodeView {
            function_starts: vec![0x20].into(),
            ..CodeView::raw(&code, vapor_forge_patterns::scan::CodeArch::X86)
        };
        let result = resolve_entry_group_with(&view, &[PatternRef::from(entry)], None).unwrap();
        assert_eq!(result.target_offset, 0x20);
        assert_eq!(result.match_count, 1);
    }
}

#[test]
fn steamui_run_frame64_requires_the_controller_tick() {
    let mut code = vec![0x90; 0x120];
    place_asm64(&mut code, 0x10, |a| {
        let mut clock = a.create_label();
        a.push(r15)?;
        a.push(rbx)?;
        a.sub(rsp, 0x38)?;
        a.mov(rbx, rdi)?;
        a.call(clock)?;
        a.pxor(xmm1, xmm1)?;
        a.pxor(xmm2, xmm2)?;
        a.cvtsd2ss(xmm0, xmm0)?;
        a.cvtss2sd(xmm2, xmm0)?;
        a.cvtss2sd(xmm1, dword_ptr(rbx + 0x8a4))?;
        a.comisd(xmm2, xmm1)?;
        a.cvtss2sd(xmm1, dword_ptr(rbx + 0x10b0))?;
        a.comisd(xmm2, xmm1)?;
        a.ret()?;
        a.set_label(&mut clock)?;
        a.ret()
    });
    assert!(steamui_run_frame64_evidence(&code, 0x10).is_some_and(|e| e.is_complete()));

    // The application's own tick keeps `this` elsewhere and compares a
    // frame local instead of controller timestamps.
    let mut other = vec![0x90; 0x120];
    place_asm64(&mut other, 0x10, |a| {
        a.push(rbp)?;
        a.mov(rbp, rsp)?;
        a.mov(rbx, rdi)?;
        a.mov(rax, qword_ptr(rbx))?;
        a.call(qword_ptr(rax + 0x28))?;
        a.movsd_2(qword_ptr(rbp - 0x1238), xmm0)?;
        a.comisd(xmm0, qword_ptr(rbp - 0x1238))?;
        a.ret()
    });
    assert!(!steamui_run_frame64_evidence(&other, 0x10).is_some_and(|e| e.is_complete()));
}

#[test]
fn build_depot_dependency32_rejects_the_small_app_manager_virtual() {
    // The steamrt spill of the eight arguments; the rest of the body is
    // not modelled, so only the argument-form item is checked.
    let mut code = vec![0x90; 0x80];
    place_asm32(&mut code, 0, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.push(edi)?;
        a.push(esi)?;
        a.push(ebx)?;
        a.sub(esp, 0x22Cu32)?;
        a.mov(eax, dword_ptr(ebp + 0x08))?;
        a.mov(esi, dword_ptr(ebp + 0x10))?;
        a.mov(eax, dword_ptr(ebp + 0x14))?;
        a.mov(eax, dword_ptr(ebp + 0x24))
    });
    let arg_form = |code: &[u8]| {
        build_depot_dependency32_evidence(code, 0)
            .is_some_and(|e| !e.missing.contains(&"known depot dependency arg form"))
    };
    assert!(arg_form(&code));

    let mut small = vec![0x90; 0x80];
    place_asm32(&mut small, 0, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 0x6Cu32)?;
        a.mov(eax, dword_ptr(ebp + 0x08))?;
        a.mov(ebx, dword_ptr(ebp + 0x10))?;
        a.mov(esi, dword_ptr(ebp + 0x0C))
    });
    assert!(!arg_form(&small));
}

#[test]
fn validates_http_request_job_start64_linux_shape() {
    let mut code = vec![0x90; 0x300];
    let start = 0x20;
    place_asm64(&mut code, start + 0x10, |a| {
        a.mov(r12, rsi)?;
        a.mov(rbp, rdi)?;
        a.mov(qword_ptr(rsp + 0x08), rdx)?;
        a.add(qword_ptr(rdi + 0x40), 1)?;
        a.mov(r15, qword_ptr(rsi + 0x88))?;
        a.or(byte_ptr(r12 + 0x52), al)
    });
    place_http_download_consumer64(&mut code, 0x220);

    assert!(http_request_job_start64_evidence(&code, start)
        .is_some_and(|evidence| evidence.is_complete()));
}

#[test]
fn validates_mark_license_changed64_added_state_shape() {
    let mut code = vec![0x90; 0x300];
    let start = 0x20;
    place_asm64(&mut code, start + 0x10, |a| {
        a.mov(byte_ptr(rsp + 0x18), dl)?;
        a.mov(dword_ptr(rsp + 0x1c), esi)?;
        a.mov(edx, dword_ptr(rdi + 0x2394))?;
        a.imul_3(ebx, ebx, 0x85EBCA6Bu32)?;
        a.imul_3(ebx, ebx, 0xC2B2AE35u32)?;
        a.cmp(byte_ptr(rax + 4), 0)?;
        a.mov(byte_ptr(rsp + 0x18), 1)
    });

    assert_eq!(
        validate(
            "steamclient",
            SemanticArch::X86_64,
            "CUser::MarkLicenseAsChanged",
            &code,
            start
        ),
        Some("license change map update")
    );
}

#[test]
fn rejects_cd_key_body_as_mark_license_changed64() {
    let mut code = vec![0x90; 0x300];
    let start = 0x20;
    place_asm64(&mut code, start + 0x10, |a| {
        a.mov(ebp, esi)?;
        a.lea(r12, qword_ptr(rax + 0xF20))?;
        a.mov(ecx, 7)?;
        a.mov(dword_ptr(rsp), -1)?;
        a.mov(rdi, r13)?;
        a.test(al, al)
    });

    assert!(validate(
        "steamclient",
        SemanticArch::X86_64,
        "CUser::MarkLicenseAsChanged",
        &code,
        start
    )
    .is_none());
}

#[test]
fn recognizes_x86_cgameid_reference_abi() {
    let code = asm_bytes32(|a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.mov(eax, dword_ptr(ebp + 0x0c))?;
        a.movq(xmm0, qword_ptr(eax))
    })
    .unwrap();
    assert!(wrapper_dereferences_game_id(&code, ElfClass::Elf32));

    let by_value = asm_bytes32(|a| a.mov(eax, dword_ptr(ebp + 0x0c))).unwrap();
    assert!(!wrapper_dereferences_game_id(&by_value, ElfClass::Elf32));
}

#[test]
fn recognizes_x86_cgameid_reference_abi_after_frame_spill() {
    let code = asm_bytes32(|a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.mov(edx, dword_ptr(ebp + 0x0c))?;
        a.mov(dword_ptr(ebp - 0x70), edx)?;
        a.xor(edx, edx)?;
        a.mov(edx, dword_ptr(ebp - 0x70))?;
        a.movq(xmm0, qword_ptr(edx))
    })
    .unwrap();
    assert!(wrapper_dereferences_game_id(&code, ElfClass::Elf32));

    let by_value = asm_bytes32(|a| {
        a.mov(edx, dword_ptr(ebp + 0x0c))?;
        a.mov(dword_ptr(ebp - 0x70), edx)?;
        a.mov(eax, dword_ptr(ebp - 0x70))
    })
    .unwrap();
    assert!(!wrapper_dereferences_game_id(&by_value, ElfClass::Elf32));
}

#[test]
fn recognizes_x86_64_cgameid_reference_abi() {
    let code = asm_bytes64(|a| {
        a.mov(r12, rsi)?;
        a.mov(rax, qword_ptr(r12))
    })
    .unwrap();
    assert!(wrapper_dereferences_game_id(&code, ElfClass::Elf64));

    let by_value = asm_bytes64(|a| a.mov(rax, rsi)).unwrap();
    assert!(!wrapper_dereferences_game_id(&by_value, ElfClass::Elf64));
}

#[test]
fn validates_check_app_ownership32_ubuntu12_shape() {
    let mut code = vec![0x90; 0x420];
    let start = 0x20;
    place_asm32(&mut code, start + 0x10, |a| a.sub(esp, 0xACu32));
    place_asm32(&mut code, start + 0x20, |a| a.mov(ecx, 8));
    place_asm32(&mut code, start + 0x30, |a| a.mov(dword_ptr(eax), -1));
    place_asm32(&mut code, start + 0x40, |a| {
        a.mov(ecx, dword_ptr(eax + 0x1BD4))
    });
    place_asm32(&mut code, start + 0x50, |a| {
        a.mov(eax, dword_ptr(eax + 0x1BF0))
    });
    place_asm32(&mut code, start + 0x60, |a| a.mov(byte_ptr(eax + 0x28), 1));
    place_asm32(&mut code, start + 0x70, |a| a.mov(byte_ptr(eax + 0x30), 1));
    place_asm32(&mut code, start + 0x80, |a| a.mov(word_ptr(eax + 0x33), bx));
    place_asm32(&mut code, start + 0x90, |a| {
        a.mov(ecx, dword_ptr(edi + 0x0C))
    });
    place_asm32(&mut code, start + 0xa0, |a| {
        a.mov(eax, dword_ptr(eax + 0x1BC8))
    });
    place_asm32(&mut code, start + 0xb0, |a| {
        a.lea(edx, dword_ptr(eax + eax * 8))
    });
    place_asm32(&mut code, start + 0xc0, |a| {
        a.mov(byte_ptr(eax + 0x24), 1)?;
        a.mov(byte_ptr(eax + 0x26), 1)?;
        a.mov(byte_ptr(eax + 0x35), 1)
    });

    assert_eq!(
        validate(
            "steamclient",
            SemanticArch::X86,
            "CUser::CheckAppOwnership",
            &code,
            start
        ),
        Some("ownership result + license state")
    );
}

#[test]
fn validates_check_app_ownership32_steamrt_shape() {
    let mut code = vec![0x90; 0x420];
    let start = 0x20;
    place_asm32(&mut code, start + 0x10, |a| a.sub(esp, 0xACu32));
    place_asm32(&mut code, start + 0x20, |a| a.mov(ecx, 0x0D));
    place_asm32(&mut code, start + 0x30, |a| a.mov(dword_ptr(esi), -1));
    place_asm32(&mut code, start + 0x40, |a| {
        a.mov(edx, dword_ptr(eax + 0x1BD0))
    });
    place_asm32(&mut code, start + 0x50, |a| {
        a.mov(ecx, dword_ptr(eax + 0x1BEC))
    });
    place_asm32(&mut code, start + 0x60, |a| a.mov(byte_ptr(esi + 0x28), 1));
    place_asm32(&mut code, start + 0x70, |a| a.mov(byte_ptr(esi + 0x30), 1));
    place_asm32(&mut code, start + 0x80, |a| a.mov(word_ptr(esi + 0x33), di));
    place_asm32(&mut code, start + 0x90, |a| {
        a.mov(eax, dword_ptr(eax + 0x0C))
    });
    place_asm32(&mut code, start + 0xa0, |a| {
        a.mov(edx, dword_ptr(edx + 0x1BC4))
    });
    place_asm32(&mut code, start + 0xb0, |a| {
        a.lea(ecx, dword_ptr(edx + edx * 8))
    });
    place_asm32(&mut code, start + 0xc0, |a| {
        a.mov(byte_ptr(esi + 0x24), 1)?;
        a.mov(byte_ptr(esi + 0x26), 1)?;
        a.mov(byte_ptr(esi + 0x35), 1)
    });

    assert_eq!(
        validate(
            "steamclient",
            SemanticArch::X86,
            "CUser::CheckAppOwnership",
            &code,
            start
        ),
        Some("ownership result + license state")
    );
}

#[test]
fn validates_check_app_ownership64_shape() {
    let mut code = vec![0x90; 0x420];
    let start = 0x20;
    place_asm64(&mut code, start + 0x10, |a| a.sub(rsp, 0xB8));
    place_asm64(&mut code, start + 0x20, |a| a.mov(ecx, 6));
    place_asm64(&mut code, start + 0x30, |a| {
        a.mov(dword_ptr(rsp + 0x70), -1)
    });
    // The license vector base, its count, and the license state: the check
    // matches the distances between the three, not their absolute offsets.
    place_asm64(&mut code, start + 0x08, |a| {
        a.mov(rax, qword_ptr(rbx + 0x2488))
    });
    place_asm64(&mut code, start + 0x40, |a| {
        a.mov(edx, dword_ptr(rbx + 0x2498))
    });
    place_asm64(&mut code, start + 0x50, |a| {
        a.mov(r9d, dword_ptr(rbx + 0x24BC))
    });
    place_asm64(&mut code, start + 0x60, |a| a.mov(byte_ptr(r14 + 0x28), 1));
    place_asm64(&mut code, start + 0x70, |a| a.mov(byte_ptr(r14 + 0x30), 1));
    place_asm64(&mut code, start + 0x80, |a| {
        a.mov(word_ptr(r14 + 0x33), r8w)
    });
    place_asm64(&mut code, start + 0x90, |a| {
        a.mov(eax, dword_ptr(rax + 0x10))
    });
    place_asm64(&mut code, start + 0xa0, |a| {
        a.movsxd(rdx, dword_ptr(rdx + r13 * 4))
    });
    place_asm64(&mut code, start + 0xb0, |a| {
        a.mov(byte_ptr(r14 + 0x24), 1)?;
        a.mov(byte_ptr(r14 + 0x26), 1)?;
        a.mov(byte_ptr(r14 + 0x35), 1)
    });

    assert_eq!(
        validate(
            "steamclient",
            SemanticArch::X86_64,
            "CUser::CheckAppOwnership",
            &code,
            start
        ),
        Some("ownership result + license state")
    );
}

#[test]
fn discovers_steam_app32_layout_from_fill_in_app_overview() {
    let mut code = vec![0x90; 0x300];
    let start = 0x20;
    place_asm32(&mut code, start + 0x40, |a| {
        a.mov(eax, dword_ptr(ebx + 0x0C))
    });
    place_asm32(&mut code, start + 0x80, |a| {
        a.mov(edx, dword_ptr(eax + 0x08))?;
        a.mov(eax, dword_ptr(eax + 0x04))
    });
    place_asm32(&mut code, start + 0xc0, |a| {
        a.mov(eax, dword_ptr(ebx + 0x28))
    });

    let layout = discover_steam_app32_layout(&code, start).unwrap();
    assert_eq!(
        layout,
        SteamAppLayout {
            game_id_off: 0x04,
            app_id_off: 0x0c,
            purchased_time_off: 0x28,
        }
    );
}

#[test]
fn discovers_steam_app64_layout_from_fill_in_app_overview() {
    let mut code = vec![0x90; 0x300];
    let start = 0x20;
    place_asm64(&mut code, start + 0x20, |a| {
        a.mov(rax, qword_ptr(rbp + 0x08))
    });
    place_asm64(&mut code, start + 0x40, |a| {
        a.mov(r12d, dword_ptr(rbp + 0x10))
    });
    place_asm64(&mut code, start + 0x80, |a| {
        a.mov(eax, dword_ptr(rbp + 0x2C))
    });

    let layout = discover_steam_app64_layout(&code, start).unwrap();
    assert_eq!(
        layout,
        SteamAppLayout {
            game_id_off: 0x08,
            app_id_off: 0x10,
            purchased_time_off: 0x2c,
        }
    );
}

#[test]
fn discovers_app_overview_change32_layout_from_build_complete() {
    let mut code = vec![0x90; 0x180];
    let start = 0x20;
    place_asm32(&mut code, start + 0x30, |a| a.mov(byte_ptr(edx + 0x2C), 1));
    place_asm32(&mut code, start + 0x38, |a| a.or(dword_ptr(edx + 0x08), 1));
    place_asm32(&mut code, start + 0x40, |a| a.add(edx, 0x10));

    let layout = discover_app_overview_change32_layout(&code, start).unwrap();
    assert_eq!(
        layout,
        AppOverviewChangeLayout {
            app_overview_off: 0x10,
            removed_appid_off: 0x20,
        }
    );
}

#[test]
fn discovers_app_overview_change64_layout_from_build_complete() {
    let mut code = vec![0x90; 0x180];
    let start = 0x20;
    place_asm64(&mut code, start + 0x30, |a| {
        a.lea(rdi, qword_ptr(rbx + 0x18))
    });
    place_asm64(&mut code, start + 0x40, |a| a.mov(byte_ptr(rbx + 0x40), 1));
    place_asm64(&mut code, start + 0x50, |a| a.or(dword_ptr(rbx + 0x10), 1));

    let layout = discover_app_overview_change64_layout(&code, start).unwrap();
    assert_eq!(
        layout,
        AppOverviewChangeLayout {
            app_overview_off: 0x18,
            removed_appid_off: 0x30,
        }
    );
}

#[test]
fn overview_change64_accepts_swapped_registers_but_not_unrelated_flags() {
    let mut code = vec![0x90; 0x180];
    place_asm64(&mut code, 0x20, |a| a.lea(rdi, qword_ptr(rbp + 0x18)));
    place_asm64(&mut code, 0x30, |a| a.mov(byte_ptr(rbp + 0x40), 1));
    place_asm64(&mut code, 0x40, |a| a.or(dword_ptr(rbp + 0x10), 1));
    assert!(validate(
        "steamui",
        SemanticArch::X86_64,
        "CSteamUIAppController::BuildCompleteAppOverviewChange",
        &code,
        0
    )
    .is_some());

    place_asm64(&mut code, 0x40, |a| a.or(dword_ptr(rbx + 0x10), 1));
    assert!(validate(
        "steamui",
        SemanticArch::X86_64,
        "CSteamUIAppController::BuildCompleteAppOverviewChange",
        &code,
        0
    )
    .is_none());
}

#[test]
fn discovers_package_info32_layout_from_lookup_shape() {
    let mut code = vec![0x90; 0x300];
    let start = 0x20;
    place_asm32(&mut code, start, |a| {
        a.mov(esi, dword_ptr(ebp + 0x0C))?;
        a.mov(eax, dword_ptr(ebp + 0x10))?;
        a.mov(edx, dword_ptr(ebp + 0x14))
    });
    place_asm32(&mut code, start + 0x20, |a| {
        a.mov(eax, dword_ptr(eax + 0x18))
    });
    place_asm32(&mut code, start + 0x30, |a| {
        a.mov(edx, dword_ptr(ebx + 0x2C))
    });
    place_asm32(&mut code, start + 0x40, |a| {
        a.lea(eax, dword_ptr(eax + eax * 2))?;
        a.lea(eax, dword_ptr(edx + eax * 8))
    });
    place_asm32(&mut code, start + 0x50, |a| {
        a.cmp(dword_ptr(eax + 0x10), esi)
    });
    place_asm32(&mut code, start + 0x60, |a| {
        a.mov(edi, dword_ptr(eax + 0x14))
    });
    place_asm32(&mut code, start + 0x70, |a| {
        a.movq(xmm0, qword_ptr(edi + 0x08))
    });
    place_asm32(&mut code, start + 0x80, |a| a.push(0x78));

    let layout = discover_package_info32_layout(&code, start).unwrap();
    assert_eq!(layout.count_off, 0x18);
    assert_eq!(layout.elements_off, 0x2c);
    assert_eq!(layout.node_size, 0x18);
    assert_eq!(layout.node_key_off, 0x10);
    assert_eq!(layout.node_value_off, 0x14);
}

#[test]
fn discovers_package_info64_layout_from_lookup_shape() {
    let mut code = vec![0x90; 0x300];
    let start = 0x30;
    place_asm64(&mut code, start, |a| {
        a.mov(r12, rdx)?;
        a.mov(ebx, esi)
    });
    place_asm64(&mut code, start + 0x10, |a| {
        a.movsxd(rax, dword_ptr(rdi + 0x20))?;
        a.mov(rsi, qword_ptr(rdi + 0x38))
    });
    place_asm64(&mut code, start + 0x30, |a| {
        a.shl(rax, 5)?;
        a.lea(rdx, qword_ptr(rsi + rax))?;
        a.mov(ecx, dword_ptr(rdx + 0x10))?;
        a.cmp(ebx, ecx)
    });
    place_asm64(&mut code, start + 0x50, |a| {
        a.mov(r13, qword_ptr(rsi + rax + 0x18))?;
        a.cmp(qword_ptr(r13 + 0x08), r12)?;
        a.mov(qword_ptr(r13 + 0x08), r12)
    });
    place_asm64(&mut code, start + 0x70, |a| a.mov(edi, 0xa0));

    let layout = discover_package_info64_layout(&code, start).unwrap();
    assert_eq!(layout.count_off, 0x20);
    assert_eq!(layout.elements_off, 0x38);
    assert_eq!(layout.node_size, 0x20);
    assert_eq!(layout.node_key_off, 0x10);
    assert_eq!(layout.node_value_off, 0x18);
}

#[test]
fn rejects_unrelated_x64_token_map_lookup() {
    let mut code = vec![0x90; 0x200];
    let start = 0x30;
    place_asm64(&mut code, start, |a| a.movsxd(rax, dword_ptr(rdi + 0x570)));
    place_asm64(&mut code, start + 0x10, |a| {
        a.mov(rdi, qword_ptr(rdi + 0x588))
    });
    place_asm64(&mut code, start + 0x20, |a| a.imul_3(rax, rax, 0x78));
    place_asm64(&mut code, start + 0x30, |a| {
        a.mov(rdx, qword_ptr(rax + 0x10))
    });
    place_asm64(&mut code, start + 0x40, |a| {
        a.add(rax, 0x18)?;
        a.ret()
    });

    assert!(discover_package_info64_layout(&code, start).is_none());
}

#[test]
fn rejects_package_info64_lookup_with_wrong_map_layout() {
    let mut code = vec![0x90; 0x300];
    let start = 0x30;
    place_asm64(&mut code, start, |a| {
        a.mov(r12, rdx)?;
        a.mov(ebx, esi)
    });
    place_asm64(&mut code, start + 0x10, |a| {
        a.movsxd(rax, dword_ptr(rdi + 0x24))?;
        a.mov(rsi, qword_ptr(rdi + 0x40))
    });
    place_asm64(&mut code, start + 0x30, |a| {
        a.shl(rax, 5)?;
        a.lea(rdx, qword_ptr(rsi + rax))?;
        a.mov(ecx, dword_ptr(rdx + 0x10))?;
        a.cmp(ebx, ecx)
    });
    place_asm64(&mut code, start + 0x50, |a| {
        a.mov(r13, qword_ptr(rsi + rax + 0x18))?;
        a.cmp(qword_ptr(r13 + 0x08), r12)?;
        a.mov(qword_ptr(r13 + 0x08), r12)
    });
    place_asm64(&mut code, start + 0x70, |a| a.mov(edi, 0xa0));

    assert!(discover_package_info64_layout(&code, start).is_none());
}

#[test]
fn validates_is_user_subscribed_app_in_ticket32_checker() {
    let mut code = vec![0x90; 0x220];
    let start = 0x20;
    place_asm32(&mut code, start + 0x40, |a| {
        a.and(edx, -3)?;
        a.cmp(edx, 1)
    });
    place_asm32(&mut code, start + 0x70, |a| a.mov(dword_ptr(esp + 0x0C), 2));
    place_asm32(&mut code, start + 0xa0, |a| a.mov(dword_ptr(esp + 0x0C), 1));
    place_asm32(&mut code, start + 0xd0, |a| a.mov(dword_ptr(esp + 0x0C), 0));

    assert!(is_user_subscribed_app_in_ticket32_evidence(&code, start)
        .unwrap()
        .is_complete());
}

#[test]
fn rejects_is_user_subscribed_app_in_ticket32_remover() {
    let mut code = vec![0x90; 0x220];
    let start = 0x20;
    place_asm32(&mut code, start + 0x40, |a| {
        a.and(edx, -3)?;
        a.cmp(edx, 1)
    });
    place_asm32(&mut code, start + 0x70, |a| a.mov(dword_ptr(esp + 0x0C), 2));
    place_asm32(&mut code, start + 0xa0, |a| a.mov(dword_ptr(esp + 0x0C), 1));
    place_asm32(&mut code, start + 0xd0, |a| a.mov(dword_ptr(esp + 0x0C), 0));
    place_asm32(&mut code, start + 0x100, |a| {
        a.mov(dword_ptr(ecx + 0x1884), eax)
    });

    let evidence = is_user_subscribed_app_in_ticket32_evidence(&code, start).unwrap();
    assert!(!evidence.is_complete());
    assert_eq!(evidence.missing, vec!["ticket removal side effect"]);
}

#[test]
fn update_ticket32_receiver_follows_the_vtable_adjustment() {
    let mut code = vec![0x90; 0x80];
    place_asm32(&mut code, 0x10, |a| a.cmp(dword_ptr(ecx - 0x17d4), 4));
    place_asm32(&mut code, 0x30, |a| a.sub(eax, 0x18b0));

    assert!(update_ticket32_has_valid_receiver(&code, 0x18b0));
    assert!(!update_ticket32_has_valid_receiver(&code, 0x18d8));
}

#[test]
fn is_subscribed_wrapper32_follows_the_vtable_adjustment() {
    let mut code = vec![0x90; 0x80];
    place_asm32(&mut code, 0x10, |a| a.lea(eax, dword_ptr(esp + 0x10)));
    place_asm32(&mut code, 0x20, |a| a.sub(eax, 0x18b0));

    assert!(validate_is_subscribed_wrapper_abi(
        &code,
        0,
        SemanticArch::X86,
        0x18b0
    ));
    assert!(!validate_is_subscribed_wrapper_abi(
        &code,
        0,
        SemanticArch::X86,
        0x18d8
    ));
}

#[test]
fn license_vector_base32_must_be_the_license_block() {
    let mut code = vec![0x90; 0x40];
    place_asm32(&mut code, 0x10, |a| a.lea(eax, dword_ptr(esi + 0x1af8)));

    assert!(has_x86_license_vector_base32(&code, Some(0x1af8)));
    assert!(!has_x86_license_vector_base32(&code, Some(0x1ae8)));
    assert!(!has_x86_license_vector_base32(&code, None));
}

#[test]
fn cuser_adapter_resolution_rejects_missing_implementation() {
    let code = vec![0x90; 0x200];
    assert_eq!(
        resolve_cuser_adapter_implementation(
            &code,
            0,
            0x20,
            CUserAdapterKind::IsSubscribedInTicket,
            SemanticArch::X86_64,
            &HashMap::new(),
            0x1fd0,
        ),
        None
    );
}

#[test]
fn cuser_adapter_resolution_follows_wrapper_to_implementation() {
    let mut code = vec![0x90; 0x400];
    let wrapper = 0x20usize;
    let implementation = 0x280usize;
    let call = wrapper + 14;
    let displacement = (implementation as isize - (call + 5) as isize) as i32;
    let mut wrapper_bytes = vec![
        0x89, 0xd1, // mov ecx, edx
        0x48, 0x8d, 0x54, 0x24, 0x08, // lea rdx, [rsp+8]
        0x48, 0x8d, 0xbf, 0x30, 0xe0, 0xff, 0xff, // lea rdi, [rdi-0x1fd0]
        0xe8, // call implementation
    ];
    wrapper_bytes.extend_from_slice(&displacement.to_le_bytes());
    wrapper_bytes.push(0xc3);
    code[wrapper..wrapper + wrapper_bytes.len()].copy_from_slice(&wrapper_bytes);
    code[implementation..implementation + 22].copy_from_slice(&[
        0x83, 0xe2, 0xfd, 0x83, 0xfa, 0x01, // ticket status filter
        0x41, 0xb8, 0x02, 0x00, 0x00, 0x00, // return code 2
        0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, // return code 1
        0x45, 0x31, 0xc0, // return code 0
        0xc3,
    ]);

    assert_eq!(
        resolve_cuser_adapter_implementation(
            &code,
            0,
            wrapper,
            CUserAdapterKind::IsSubscribedInTicket,
            SemanticArch::X86_64,
            &HashMap::new(),
            0x1fd0,
        ),
        Some(implementation)
    );
    // The wrapper adjusts by 0x1fd0, so a vtable at another offset is not
    // its owner.
    assert_eq!(
        resolve_cuser_adapter_implementation(
            &code,
            0,
            wrapper,
            CUserAdapterKind::IsSubscribedInTicket,
            SemanticArch::X86_64,
            &HashMap::new(),
            0x1f88,
        ),
        None
    );
}

#[test]
fn rejects_unregistered_runtime_semantics() {
    let error = validate_live_pattern(
        "steamclient",
        PatternArchitecture::X86_64,
        "Unknown::Function",
        &[0xc3],
        0,
    )
    .unwrap_err();
    assert!(error.contains("no live semantic validator"));
}

#[test]
fn rejects_unrelated_function_body() {
    assert!(validate_live_pattern(
        "steamclient",
        PatternArchitecture::X86_64,
        "CSteamEngine::SetAPICallResult",
        &[0xc3; 128],
        0,
    )
    .is_err());
}

#[test]
fn every_embedded_pattern_has_x86_and_x64_runtime_validation() {
    for entry in EMBEDDED_X86.iter().chain(EMBEDDED_X86_64) {
        for platform in [PatternArchitecture::X86, PatternArchitecture::X86_64] {
            assert!(
                has_live_validator(entry.module, platform, entry.name),
                "missing {} validator for {}",
                platform.as_str(),
                entry.name
            );
        }
    }
}
