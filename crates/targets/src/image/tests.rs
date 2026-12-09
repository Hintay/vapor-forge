//! The image layer on synthetic images of each platform. Code is assembled
//! with iced (x86) or encoded word by word (arm64).

use iced_x86::code_asm::*;
use iced_x86::BlockEncoderOptions;

use super::*;
use crate::function_starts::FunctionStarts;

fn starts_image<'a>(
    arch: Arch,
    segments: Vec<Segment<'a>>,
    code: Segment<'a>,
    starts: &[u64],
    pointers: Pointers<'a>,
) -> Image<'a> {
    let offsets: Vec<usize> = starts
        .iter()
        .map(|&start| (start - code.address) as usize)
        .collect();
    Image::new(
        Format::Elf,
        arch,
        segments,
        code,
        Functions::Starts(FunctionStarts::from(offsets)),
        pointers,
        None,
    )
}

fn segment(address: u64, bytes: &[u8], executable: bool, writable: bool) -> Segment<'_> {
    Segment {
        address,
        bytes,
        executable,
        writable,
    }
}

/// Assemble at `base`; returns the bytes and the address of each label.
fn assemble(mut a: CodeAssembler, base: u64, labels: &[CodeLabel]) -> (Vec<u8>, Vec<u64>) {
    let result = a
        .assemble_options(base, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
        .unwrap();
    let addresses = labels
        .iter()
        .map(|label| result.label_ip(label).unwrap())
        .collect();
    (result.inner.code_buffer, addresses)
}

mod x86_64 {
    use super::*;

    const CODE: u64 = 0x1000;
    const RODATA: u64 = 0x5000;
    const DATA: u64 = 0x6000;
    const R_X86_64_RELATIVE: u64 = 8;

    struct Sample {
        code: Vec<u8>,
        rodata: Vec<u8>,
        data: Vec<u8>,
        rela: Vec<u8>,
        /// scope, callee, a, c, thunk_c, d, w0, w1, tail, full
        at: Vec<u64>,
    }

    fn sample() -> Sample {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut labels: Vec<CodeLabel> = (0..10).map(|_| a.create_label()).collect();
        let [scope, callee, f_a, f_c, thunk_c, f_d, w0, w1, tail, full] = labels.as_mut_slice()
        else {
            unreachable!()
        };
        let mut interface = a.create_label();
        let mut get_steam_id = a.create_label();
        let mut ownership = a.create_label();

        a.set_label(scope).unwrap();
        a.push(rbp).unwrap();
        a.lea(rax, ptr(*tail)).unwrap();
        a.call(*callee).unwrap();
        a.pop(rbp).unwrap();
        a.ret().unwrap();
        a.set_label(callee).unwrap();
        a.ret().unwrap();
        a.set_label(f_a).unwrap();
        a.ret().unwrap();
        a.set_label(f_c).unwrap();
        a.ret().unwrap();
        a.set_label(thunk_c).unwrap();
        a.sub(rdi, 0x40).unwrap();
        a.jmp(*f_c).unwrap();
        a.set_label(f_d).unwrap();
        a.call(*callee).unwrap();
        a.ret().unwrap();
        // Itanium wrappers may load the interface name before the method's.
        a.set_label(w0).unwrap();
        a.mov(dword_ptr(rsp + 0x48), 0x1111).unwrap();
        a.lea(rbx, ptr(interface)).unwrap();
        a.lea(r9, ptr(get_steam_id)).unwrap();
        a.ret().unwrap();
        a.set_label(w1).unwrap();
        a.mov(dword_ptr(rsp + 0x48), 0x2222).unwrap();
        a.lea(rbx, ptr(ownership)).unwrap();
        a.lea(r9, ptr(interface)).unwrap();
        a.ret().unwrap();
        a.db(b"\0").unwrap();
        a.set_label(full).unwrap();
        a.db(b"CScope::").unwrap();
        a.set_label(tail).unwrap();
        a.db(b"Name\0").unwrap();
        a.set_label(&mut interface).unwrap();
        a.db(b"IClientUser\0").unwrap();
        a.set_label(&mut get_steam_id).unwrap();
        a.db(b"GetSteamID\0").unwrap();
        a.set_label(&mut ownership).unwrap();
        a.db(b"GetAppOwnershipInfo\0").unwrap();
        let (code, at) = assemble(a, CODE, &labels);

        let names = [
            "5CUser\0",
            "11IClientUser\0",
            "14IClientUserMap\0",
            "5IBase\0",
        ];
        let mut rodata = Vec::new();
        let mut name_at = Vec::new();
        for name in names {
            name_at.push(RODATA + rodata.len() as u64);
            rodata.extend_from_slice(name.as_bytes());
        }

        // Words of the data segment: `Some` pointers are relocated, `None`
        // integers are stored.
        let ti_base = DATA;
        let ti_interface = DATA + 0x10;
        let ti_map = DATA + 0x20;
        let ti_user = DATA + 0x30;
        let words: Vec<(Option<u64>, u64)> = vec![
            (None, 0),
            (Some(name_at[3]), 0),
            (None, 0),
            (Some(name_at[1]), 0),
            (None, 0),
            (Some(name_at[2]), 0),
            // CUser: a vmi typeinfo, IBase at 0 and IClientUser at 0x40.
            (None, 0),
            (Some(name_at[0]), 0),
            (None, 2 << 32),
            (Some(ti_base), 0),
            (None, 2),
            (Some(ti_interface), 0),
            (None, 0x40 << 8 | 2),
            // CUser primary vtable.
            (None, 0),
            (Some(ti_user), 0),
            (Some(at[2]), 0),
            (None, 0),
            // CUser's IClientUser vtable.
            (None, (-0x40i64) as u64),
            (Some(ti_user), 0),
            (Some(at[4]), 0),
            (Some(at[5]), 0),
            (None, 0),
            // The proxy's vtable.
            (None, 0),
            (Some(ti_map), 0),
            (Some(at[6]), 0),
            (Some(at[7]), 0),
            (None, 0),
        ];
        let mut data = Vec::new();
        let mut rela = Vec::new();
        for (index, (pointer, raw)) in words.into_iter().enumerate() {
            data.extend_from_slice(&raw.to_le_bytes());
            if let Some(target) = pointer {
                for word in [DATA + 8 * index as u64, R_X86_64_RELATIVE, target] {
                    rela.extend_from_slice(&word.to_le_bytes());
                }
            }
        }
        Sample {
            code,
            rodata,
            data,
            rela,
            at,
        }
    }

    fn image(sample: &Sample) -> Image<'_> {
        let code = segment(CODE, &sample.code, true, false);
        let table = RelativeRelocations::from_table(&sample.rela, R_X86_64_RELATIVE as u32);
        starts_image(
            Arch::X86_64,
            vec![
                code,
                segment(RODATA, &sample.rodata, false, false),
                segment(DATA, &sample.data, false, true),
            ],
            code,
            &sample.at[..8],
            Pointers::Relocated(table),
        )
    }

    #[test]
    fn finds_tail_merged_strings_and_their_functions() {
        let sample = sample();
        let image = image(&sample);
        let (scope, tail, full) = (sample.at[0], sample.at[8], sample.at[9]);
        assert_eq!(image.strings("Name"), [tail]);
        assert_eq!(image.strings_ending("::Name"), [full]);
        assert!(image.strings("CScope::Name").contains(&full));
        assert_eq!(image.functions_referencing_string("Name"), [scope]);
        assert_eq!(image.function_containing(scope + 3), Some(scope));
        assert_eq!(
            image.function_bounds(scope + 3),
            Some((scope, sample.at[1]))
        );
    }

    #[test]
    fn indexes_calls_both_ways() {
        let sample = sample();
        let image = image(&sample);
        let (scope, callee, d) = (sample.at[0], sample.at[1], sample.at[5]);
        assert_eq!(image.call_sites(callee).len(), 2);
        assert_eq!(image.callers(callee), [scope, d]);
        assert_eq!(image.callees(scope), [callee]);
        assert!(image.callees(callee).is_empty());
    }

    #[test]
    fn reads_vtables_bases_and_thunks() {
        let sample = sample();
        let image = image(&sample);
        let vtables = image.vtables_of("CUser");
        assert_eq!(vtables.len(), 2);
        let primary = image.primary_vtable("CUser").unwrap();
        assert_eq!(primary.address, DATA + 15 * 8);
        assert_eq!(primary.slots, [sample.at[2]]);
        let secondary = image.subobject_vtable("CUser", "IClientUser").unwrap();
        assert_eq!(secondary.offset_to_top, -0x40);
        assert_eq!(secondary.slots, [sample.at[4], sample.at[5]]);
        assert_eq!(image.subobject_vtable("CUser", "IBase"), Some(primary));
        assert_eq!(image.thunk_target(sample.at[4]), sample.at[3]);
        assert_eq!(image.thunk_target(sample.at[3]), sample.at[3]);
    }

    #[test]
    fn names_ipc_slots_and_implementations() {
        let sample = sample();
        let image = image(&sample);
        let layout = image.interface("IClientUser").unwrap();
        assert_eq!(layout.slot_count, 2);
        assert_eq!(layout.slots_of("GetSteamID"), [0]);
        assert_eq!(layout.slots_of("GetAppOwnershipInfo"), [1]);
        assert_eq!(layout.methods[0].func_hash, 0x1111);
        assert_eq!(
            image.proxy_method("IClientUser", "GetAppOwnershipInfo"),
            Ok(sample.at[7])
        );
        assert_eq!(
            image.implementation("CUser", "IClientUser", "GetSteamID"),
            Ok((sample.at[3], 0x40))
        );
        assert_eq!(
            image.implementation("CUser", "IClientUser", "GetAppOwnershipInfo"),
            Ok((sample.at[5], 0x40))
        );
        assert!(image.interface("IClientApps").is_err());
    }

    #[test]
    fn identity_names_the_method_a_proxy_serializes() {
        use crate::names::PROXY_GET_STEAM_ID;
        use crate::unix::identity;

        let sample = sample();
        let image = image(&sample);
        assert!(identity::check(&image, "steamclient", PROXY_GET_STEAM_ID, sample.at[6]).is_ok());
        // Another method's wrapper of the same interface.
        assert_eq!(
            identity::check(&image, "steamclient", PROXY_GET_STEAM_ID, sample.at[7]),
            Err("serializes IClientUser::GetAppOwnershipInfo, not GetSteamID".to_owned())
        );
        // Not a proxy wrapper.
        assert!(identity::check(&image, "steamclient", PROXY_GET_STEAM_ID, sample.at[1]).is_err());
    }

    /// The sample as the loader maps it at `BASE`: an ELF header and program
    /// headers, the segments at their addresses, pointers relocated and the
    /// data covered by `PT_GNU_RELRO`, and an `.eh_frame_hdr` for the
    /// function table.
    const BASE: u64 = 0x7f00_0000_0000;
    const EH_FRAME: u64 = 0x8000;

    fn loaded(sample: &Sample) -> Vec<u8> {
        let starts: Vec<(u64, u64, bool)> = sample.at[..8]
            .windows(2)
            .map(|pair| (pair[0], pair[1], false))
            // The last wrapper ends where the strings after it begin.
            .chain(std::iter::once((sample.at[7], sample.at[9], false)))
            .collect();
        let eh = crate::elf_module::tests::eh_frame(EH_FRAME, &starts);
        let mut memory = vec![0u8; EH_FRAME as usize + eh.len()];
        let mut put = |at: u64, bytes: &[u8]| {
            memory[at as usize..at as usize + bytes.len()].copy_from_slice(bytes)
        };
        put(CODE, &sample.code);
        put(RODATA, &sample.rodata);
        put(DATA, &sample.data);
        put(EH_FRAME, &eh);
        for (slot, target) in
            RelativeRelocations::from_table(&sample.rela, R_X86_64_RELATIVE as u32).iter()
        {
            put(slot, &(BASE + target).to_le_bytes());
        }
        // (type, flags, vaddr, size): loads R, R+X, R, R+W and R, then
        // PT_GNU_RELRO and PT_GNU_EH_FRAME.
        let headers: [(u32, u32, u64, u64); 7] = [
            (1, 4, 0, 0x1000),
            (1, 5, CODE, sample.code.len() as u64),
            (1, 4, RODATA, sample.rodata.len() as u64),
            (1, 6, DATA, sample.data.len() as u64),
            (1, 4, EH_FRAME, eh.len() as u64),
            (0x6474_e552, 4, DATA, sample.data.len() as u64),
            (0x6474_e550, 4, EH_FRAME, eh.len() as u64),
        ];
        let mut header = vec![0u8; 64];
        header[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        header[16..20].copy_from_slice(&[3, 0, 62, 0]);
        header[32..40].copy_from_slice(&64u64.to_le_bytes());
        header[54..56].copy_from_slice(&56u16.to_le_bytes());
        header[56..58].copy_from_slice(&(headers.len() as u16).to_le_bytes());
        for (kind, flags, vaddr, size) in headers {
            header.extend_from_slice(&kind.to_le_bytes());
            header.extend_from_slice(&flags.to_le_bytes());
            for word in [vaddr, vaddr, vaddr, size, size, 0x1000] {
                header.extend_from_slice(&word.to_le_bytes());
            }
        }
        put(0, &header);
        memory
    }

    #[test]
    fn a_mapped_image_answers_like_its_file() {
        let sample = sample();
        let file = image(&sample);
        let memory = loaded(&sample);
        let read = |address: u64, len: usize| {
            let start = usize::try_from(address.checked_sub(BASE)?).ok()?;
            memory.get(start..start.checked_add(len)?)
        };
        let mapped = Image::mapped_elf(BASE, &read).unwrap();

        assert_eq!(mapped.arch(), Arch::X86_64);
        assert_eq!(mapped.code().address, CODE);
        assert_eq!(mapped.strings("Name"), file.strings("Name"));
        assert_eq!(
            mapped.functions_referencing_string("Name"),
            file.functions_referencing_string("Name")
        );
        assert_eq!(mapped.callers(sample.at[1]), file.callers(sample.at[1]));
        assert_eq!(mapped.vtables_of("CUser"), file.vtables_of("CUser"));
        assert_eq!(
            mapped.subobject_vtable("CUser", "IClientUser"),
            file.subobject_vtable("CUser", "IClientUser")
        );
        assert_eq!(
            mapped.interface("IClientUser").unwrap(),
            file.interface("IClientUser").unwrap()
        );
        assert_eq!(
            mapped.implementation("CUser", "IClientUser", "GetAppOwnershipInfo"),
            file.implementation("CUser", "IClientUser", "GetAppOwnershipInfo")
        );
        // Relocated pointers are read back as image addresses.
        assert_eq!(mapped.pointer_at(DATA + 8), Some(RODATA + 7 + 14 + 17));
        assert_eq!(
            mapped.pointers_to(DATA + 0x30),
            file.pointers_to(DATA + 0x30)
        );
    }

    #[test]
    fn a_mapped_image_leaves_out_data_the_loader_keeps_writable() {
        let sample = sample();
        let mut memory = loaded(&sample);
        // Without PT_GNU_RELRO, the data segment is not read.
        memory[64 + 5 * 56..64 + 5 * 56 + 4].copy_from_slice(&0u32.to_le_bytes());
        let read = |address: u64, len: usize| {
            let start = usize::try_from(address.checked_sub(BASE)?).ok()?;
            memory.get(start..start.checked_add(len)?)
        };
        let mapped = Image::mapped_elf(BASE, &read).unwrap();
        assert!(mapped.segments().iter().all(|segment| !segment.writable));
        assert!(mapped.vtables_of("CUser").is_empty());
    }
}

mod i686 {
    use super::*;

    const CODE: u64 = 0x1000;
    const RODATA: u64 = 0x5000;
    const GOT: u32 = 0x9000;

    /// `thunk`, `f0`, `f1`: `f0` gets the GOT from `__x86.get_pc_thunk.bx`,
    /// spills it, returns early on one path and reloads it on the other;
    /// `f1` uses `call $+5; pop`.
    fn assemble_pic(after: u32, next: u32) -> (Vec<u8>, Vec<u64>) {
        let mut a = CodeAssembler::new(32).unwrap();
        let mut labels: Vec<CodeLabel> = (0..6).map(|_| a.create_label()).collect();
        let [thunk, f0, after_call, early, f1, popped] = labels.as_mut_slice() else {
            unreachable!()
        };
        let string = RODATA as u32;
        a.set_label(thunk).unwrap();
        a.mov(ebx, dword_ptr(esp)).unwrap();
        a.ret().unwrap();
        a.set_label(f0).unwrap();
        a.push(ebp).unwrap();
        a.mov(ebp, esp).unwrap();
        a.push(ebx).unwrap();
        a.call(*thunk).unwrap();
        a.set_label(after_call).unwrap();
        a.add(ebx, GOT.wrapping_sub(after) as i32).unwrap();
        a.mov(dword_ptr(ebp - 0x10), ebx).unwrap();
        a.test(eax, eax).unwrap();
        a.jne(*early).unwrap();
        a.pop(ebx).unwrap();
        a.pop(ebp).unwrap();
        a.ret().unwrap();
        a.set_label(early).unwrap();
        a.mov(ebx, dword_ptr(ebp + 8)).unwrap();
        a.mov(ecx, dword_ptr(ebp - 0x10)).unwrap();
        a.lea(eax, ptr(ecx + string.wrapping_sub(GOT) as i32))
            .unwrap();
        a.ret().unwrap();
        a.set_label(f1).unwrap();
        a.call(*popped).unwrap();
        a.set_label(popped).unwrap();
        a.pop(eax).unwrap();
        a.add(eax, GOT.wrapping_sub(next) as i32).unwrap();
        a.lea(edx, ptr(eax + string.wrapping_sub(GOT) as i32))
            .unwrap();
        a.ret().unwrap();
        assemble(a, CODE, &labels)
    }

    #[test]
    fn follows_got_relative_loads_through_spills_and_epilogues() {
        // The adds take 32-bit immediates either way, so the layout is fixed.
        let (_, at) = assemble_pic(0x7fff_0000, 0x7fff_0000);
        let (code, at) = assemble_pic(at[2] as u32, at[5] as u32);
        let rodata = b"PicString\0";
        let code_segment = segment(CODE, &code, true, false);
        let image = starts_image(
            Arch::X86,
            vec![code_segment, segment(RODATA, rodata, false, false)],
            code_segment,
            &[at[0], at[1], at[4]],
            Pointers::Stored,
        );
        assert_eq!(
            image.functions_referencing_string("PicString"),
            [at[1], at[4]]
        );
        assert_eq!(image.callers(at[0]), [at[1]]);
        // Program counter reads are not calls to a function.
        assert!(image.callees(at[1]).is_empty());
        assert!(image.callees(at[4]).is_empty());
    }
}

mod arm64 {
    use super::*;

    const CODE: u64 = 0x10000;
    const ANCHOR: u64 = 0x20000;
    const ADR_STRING: u64 = 0x20100;
    const DATA: u64 = 0x30000;

    fn adrp(rd: u32, pc: u64, target: u64) -> u32 {
        let pages = ((target >> 12) as i64 - (pc >> 12) as i64) as u32;
        0x9000_0000 | (pages & 3) << 29 | (pages >> 2 & 0x7_FFFF) << 5 | rd
    }

    fn adr(rd: u32, pc: u64, target: u64) -> u32 {
        let offset = (target as i64 - pc as i64) as u32;
        0x1000_0000 | (offset & 3) << 29 | (offset >> 2 & 0x7_FFFF) << 5 | rd
    }

    fn add(rd: u32, rn: u32, imm: u32) -> u32 {
        0x9100_0000 | imm << 10 | rn << 5 | rd
    }

    fn branch(opcode: u32, pc: u64, target: u64) -> u32 {
        opcode | ((target as i64 - pc as i64) / 4) as u32 & 0x03FF_FFFF
    }

    const RET: u32 = 0xD65F_03C0;

    /// `f0` builds a section anchor in x19, which the early return's
    /// epilogue restores before the branch target uses it.
    fn code() -> Vec<u32> {
        let pc = |index: u64| CODE + 4 * index;
        let f1 = pc(12);
        vec![
            adrp(19, pc(0), ANCHOR),
            add(19, 19, (ANCHOR & 0xFFF) as u32),
            0xB400_0000 | 4 << 5 | 1, // cbz x1, +0x10
            0xF940_07F3,              // ldr x19, [sp, #8]
            RET,
            0xD503_201F, // nop
            add(0, 19, 0x10),
            adr(2, pc(7), ADR_STRING),
            0x5280_0000 | 0x5678 << 5 | 3, // movz w3, #0x5678
            0x72A0_0000 | 0x1234 << 5 | 3, // movk w3, #0x1234, lsl #16
            branch(0x9400_0000, pc(10), f1),
            RET,
            RET,                         // f1
            0xD280_0000 | 0x40 << 5 | 8, // mov x8, #0x40
            0xCB08_0000,                 // sub x0, x0, x8
            branch(0x1400_0000, pc(15), f1),
        ]
    }

    #[test]
    fn tracks_anchors_adr_calls_and_hashes() {
        let code: Vec<u8> = code().iter().flat_map(|word| word.to_le_bytes()).collect();
        let mut rodata = vec![0u8; 0x200];
        rodata[0x10..0x1f].copy_from_slice(b"AnchoredString\0");
        rodata[0x100..0x10a].copy_from_slice(b"AdrString\0");
        let mut data = Vec::new();
        // A rebase of DYLD_CHAINED_PTR_64 with high8 and next set, then a bind.
        data.extend_from_slice(&((ANCHOR + 0x10) | (0x80 << 36) | (1 << 51)).to_le_bytes());
        data.extend_from_slice(&(1u64 << 63 | 5).to_le_bytes());
        let code_segment = segment(CODE, &code, true, false);
        let (f0, f1, thunk) = (CODE, CODE + 0x30, CODE + 0x34);
        let image = starts_image(
            Arch::Arm64,
            vec![
                code_segment,
                segment(ANCHOR, &rodata, false, false),
                segment(DATA, &data, false, true),
            ],
            code_segment,
            &[f0, f1, thunk],
            Pointers::Chained,
        );
        assert_eq!(image.functions_referencing_string("AnchoredString"), [f0]);
        assert_eq!(image.functions_referencing_string("AdrString"), [f0]);
        assert_eq!(image.callers(f1), [f0]);
        assert_eq!(image.callees(f0), [f1]);
        let mut hashes = Vec::new();
        image.walk(f0, f1, usize::MAX, |event| {
            if let Event::Immediate32 { value, .. } = event {
                hashes.push(value);
            }
            true
        });
        assert_eq!(hashes, [0x1234_5678]);
        assert_eq!(image.thunk_target(thunk), f1);
        assert_eq!(image.thunk_target(f0), f0);
        assert_eq!(image.pointer_at(DATA), Some(ANCHOR + 0x10));
        assert_eq!(image.pointer_at(DATA + 8), None);
        assert_eq!(image.pointers_to(ANCHOR + 0x10), [DATA]);
    }
}

mod pe {
    use super::*;
    use crate::msvc_vtable::PeImage;

    const BASE: u64 = 0x1_8000_0000;
    const TEXT_RVA: u32 = 0x1000;
    const RDATA_RVA: u32 = 0x4000;
    const IMAGE_SIZE: usize = 0x8000;

    /// A mapped image with `.text` and `.rdata`, built field by field.
    struct Builder {
        bytes: Vec<u8>,
        rdata_cursor: u32,
        text_cursor: u32,
    }

    impl Builder {
        fn new() -> Self {
            let mut bytes = vec![0u8; IMAGE_SIZE];
            bytes[..2].copy_from_slice(b"MZ");
            bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
            bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
            bytes[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
            bytes[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
            bytes[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
            bytes[0x98 + 24..0x98 + 32].copy_from_slice(&BASE.to_le_bytes());
            let table = 0x98 + 0xf0;
            for (index, (name, rva, size)) in [
                (b".text\0\0\0", TEXT_RVA, 0x3000u32),
                (b".rdata\0\0", RDATA_RVA, 0x4000u32),
            ]
            .into_iter()
            .enumerate()
            {
                let entry = table + 40 * index;
                bytes[entry..entry + 8].copy_from_slice(name);
                bytes[entry + 8..entry + 12].copy_from_slice(&size.to_le_bytes());
                bytes[entry + 12..entry + 16].copy_from_slice(&rva.to_le_bytes());
                bytes[entry + 16..entry + 20].copy_from_slice(&size.to_le_bytes());
                bytes[entry + 20..entry + 24].copy_from_slice(&rva.to_le_bytes());
            }
            Self {
                bytes,
                rdata_cursor: RDATA_RVA,
                text_cursor: TEXT_RVA,
            }
        }

        fn put(&mut self, rva: u32, data: &[u8]) {
            self.bytes[rva as usize..rva as usize + data.len()].copy_from_slice(data);
        }

        fn rdata(&mut self, data: &[u8]) -> u32 {
            self.rdata_cursor = (self.rdata_cursor + 7) & !7;
            let rva = self.rdata_cursor;
            self.put(rva, data);
            self.rdata_cursor += data.len() as u32;
            rva
        }

        fn type_descriptor(&mut self, name: &str) -> u32 {
            let mut data = vec![0u8; 16];
            data.extend_from_slice(name.as_bytes());
            data.push(0);
            self.rdata(&data)
        }

        /// Hierarchy descriptor listing `bases` as (type descriptor, mdisp).
        fn hierarchy(&mut self, bases: &[(u32, i32)]) -> u32 {
            let descriptors: Vec<u32> = bases
                .iter()
                .map(|&(type_descriptor, mdisp)| {
                    let mut data = Vec::new();
                    data.extend_from_slice(&type_descriptor.to_le_bytes());
                    data.extend_from_slice(&0u32.to_le_bytes());
                    data.extend_from_slice(&mdisp.to_le_bytes());
                    data.extend_from_slice(&(-1i32).to_le_bytes());
                    data.extend_from_slice(&0i32.to_le_bytes());
                    data.extend_from_slice(&0u32.to_le_bytes());
                    self.rdata(&data)
                })
                .collect();
            let array: Vec<u8> = descriptors.iter().flat_map(|d| d.to_le_bytes()).collect();
            let array = self.rdata(&array);
            let mut data = Vec::new();
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(&(bases.len() as u32).to_le_bytes());
            data.extend_from_slice(&array.to_le_bytes());
            self.rdata(&data)
        }

        /// A vtable of `slots` tagged with a locator; returns the vtable RVA.
        fn vtable(
            &mut self,
            type_descriptor: u32,
            hierarchy: u32,
            offset: u32,
            slots: &[u32],
        ) -> u32 {
            self.rdata_cursor = (self.rdata_cursor + 7) & !7;
            let col = self.rdata_cursor;
            let mut data = Vec::new();
            for value in [1u32, offset, 0, type_descriptor, hierarchy, col] {
                data.extend_from_slice(&value.to_le_bytes());
            }
            self.rdata(&data);
            let mut table = (BASE + u64::from(col)).to_le_bytes().to_vec();
            for &slot in slots {
                table.extend_from_slice(&(BASE + u64::from(slot)).to_le_bytes());
            }
            // A null entry ends the slot list.
            table.extend_from_slice(&0u64.to_le_bytes());
            self.rdata(&table) + 8
        }

        fn code(&mut self, bytes: &[u8]) -> u32 {
            let rva = self.text_cursor;
            self.put(rva, bytes);
            self.text_cursor += ((bytes.len() as u32) + 15) & !15;
            rva
        }

        /// An IPC proxy wrapper in the shape the client build uses: the hash
        /// is stored as an immediate and both names are loaded RIP-relative.
        fn wrapper(&mut self, method: &str, interface: &str, hash: u32) -> u32 {
            let rva = self.text_cursor;
            let mut a = CodeAssembler::new(64).unwrap();
            let mut method_label = a.create_label();
            let mut interface_label = a.create_label();
            a.push(rbp).unwrap();
            a.mov(rbp, rsp).unwrap();
            a.mov(dword_ptr(rsp + 0x48), hash).unwrap();
            a.lea(rbx, ptr(method_label)).unwrap();
            a.lea(r9, ptr(interface_label)).unwrap();
            a.pop(rbp).unwrap();
            a.ret().unwrap();
            a.set_label(&mut method_label).unwrap();
            a.db(method.as_bytes()).unwrap();
            a.db(&[0]).unwrap();
            a.set_label(&mut interface_label).unwrap();
            a.db(interface.as_bytes()).unwrap();
            a.db(&[0]).unwrap();
            let code = a.assemble(BASE + u64::from(rva)).unwrap();
            self.code(&code)
        }
    }

    fn sample() -> Vec<u8> {
        let mut b = Builder::new();
        let names = ["GetSteamID", "GetSubscribedApps"];
        let wrappers: Vec<u32> = names
            .iter()
            .enumerate()
            .map(|(index, name)| b.wrapper(name, "IClientUser", 0x1000 + index as u32))
            .collect();
        let impl0 = b.code(&[0xc3]);
        let impl1 = b.code(&[0xc3]);
        let other = b.code(&[0xc3]);

        let proxy_td = b.type_descriptor(".?AVIClientUserMap@@");
        let proxy_hierarchy = b.hierarchy(&[(proxy_td, 0)]);
        b.vtable(proxy_td, proxy_hierarchy, 0, &wrappers);

        let class_td = b.type_descriptor(".?AVCUser@@");
        let iface_td = b.type_descriptor(".?AVIClientUser@@");
        let other_td = b.type_descriptor(".?AVIOther@@");
        let hierarchy = b.hierarchy(&[(class_td, 0), (other_td, 0), (iface_td, 0x40)]);
        b.vtable(class_td, hierarchy, 0, &[other]);
        b.vtable(class_td, hierarchy, 0x40, &[impl0, impl1]);
        b.bytes
    }

    #[test]
    fn names_proxy_slots_and_finds_the_implementation() {
        let bytes = sample();
        let image = Image::pe(PeImage::from_mapped(&bytes, BASE).unwrap()).unwrap();
        let layout = image.interface("IClientUser").unwrap();
        assert_eq!(layout.slot_count, 2);
        assert_eq!(layout.slots_of("GetSubscribedApps"), [1]);
        assert_eq!(layout.methods[0].name, "GetSteamID");
        assert_eq!(layout.methods[0].func_hash, 0x1000);
        let vtable = image.subobject_vtable("CUser", "IClientUser").unwrap();
        assert_eq!(vtable.subobject_offset(), 0x40);
        assert_eq!(vtable.slots.len(), 2);
        let (function, subobject) = image
            .implementation("CUser", "IClientUser", "GetSubscribedApps")
            .unwrap();
        assert_eq!((function, subobject), (vtable.slots[1], 0x40));
        assert_eq!(image.vtables_of("CUser").len(), 2);
    }

    #[test]
    fn follows_pdata_chains_to_the_primary_entry() {
        // Unwind info: a primary entry at 0x3000, and at 0x3010 a chained one
        // whose parent entry follows its (empty) unwind codes.
        let mut unwind = vec![0u8; 0x30];
        unwind[0] = 1;
        unwind[0x10] = 1 | UNWIND_CHAIN << 3;
        for (at, value) in [(0x14, 0x1000u32), (0x18, 0x1040), (0x1c, 0x3000)] {
            unwind[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let text = [0xccu8; 0x100];
        let code = segment(0x1000, &text, true, false);
        let entries = vec![
            functions::RuntimeFunction::new(0x1000, 0x1040, 0x3000),
            functions::RuntimeFunction::new(0x1040, 0x1060, 0x3010),
            functions::RuntimeFunction::new(0x1080, 0x10c0, 0x3000),
        ];
        let image = Image::new(
            Format::Pe,
            Arch::X86_64,
            vec![code, segment(0x3000, &unwind, false, false)],
            code,
            Functions::Pdata(entries),
            Pointers::Based(0),
            None,
        );
        assert_eq!(image.function_containing(0x1050), Some(0x1000));
        assert_eq!(image.function_containing(0x1090), Some(0x1080));
        assert_eq!(image.function_containing(0x1070), None);
        assert_eq!(image.function_end(0x1000), Some(0x1060));
        assert_eq!(image.function_bounds(0x1050), Some((0x1000, 0x1060)));
        assert_eq!(
            image.function_entries().collect::<Vec<_>>(),
            [0x1000, 0x1040, 0x1080]
        );
    }

    const UNWIND_CHAIN: u8 = 0x4;

    #[test]
    fn follows_only_plain_jumps_from_msvc_slots() {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut labels: Vec<CodeLabel> = (0..3).map(|_| a.create_label()).collect();
        let [target, plain, adjusting] = labels.as_mut_slice() else {
            unreachable!()
        };
        a.set_label(target).unwrap();
        a.ret().unwrap();
        a.set_label(plain).unwrap();
        a.jmp(*target).unwrap();
        a.set_label(adjusting).unwrap();
        a.sub(rcx, 0x10).unwrap();
        a.jmp(*target).unwrap();
        let (code, at) = assemble(a, 0x1000, &labels);
        let code = segment(0x1000, &code, true, false);
        let image = Image::new(
            Format::Pe,
            Arch::X86_64,
            vec![code],
            code,
            Functions::Pdata(Vec::new()),
            Pointers::Based(0),
            None,
        );
        assert_eq!(image.thunk_target(at[1]), at[0]);
        assert_eq!(image.thunk_target(at[2]), at[2]);
    }
}
