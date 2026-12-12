//! HTTP request fields shared by the live hook and offline validation.
//!
//! Steam streams a response through the request's download handler. A
//! consumer loads the request from the request handle, the handler from the
//! request, and calls the handler's vtable with the handle as the second
//! argument: slot 6 with the response headers, slot 7 with a body buffer.
//! Both consumers must name the same request field of the handle and the
//! same handler field of the request. The rest of the request tail sits at
//! fixed distances below the handler: builds move the whole tail together.

use std::collections::BTreeMap;
use std::ops::Range;

use crate::flow::{Access, Arm64, Body, Fact, Isa, Origin, X86, X86_64};
use crate::function_starts::FunctionStarts;
use crate::scan::CodeArch;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestLayout {
    pub host: usize,
    pub path: usize,
    /// The request body `CUtlBuffer`'s data pointer and put position.
    pub body_data: usize,
    pub body_size: usize,
    pub download_handler: usize,
    /// The request handle's request and response pointers.
    pub job_request: usize,
    pub job_response: usize,
}

/// The handler's vtable slots for the response headers and a body chunk.
const HEADERS_SLOT: i64 = 6;
const BODY_SLOT: i64 = 7;
/// Bytes traced past the last candidate call of a function.
const TRACE_TAIL: usize = 0x100;
/// Longest function prefix traced for its candidate calls.
const MAX_TRACE: usize = 0x4000;

/// [`decode`] for the code of `arch`.
pub fn decode_for(
    arch: CodeArch,
    code: &[u8],
    starts: &FunctionStarts<'_>,
) -> Result<RequestLayout, &'static str> {
    match arch {
        CodeArch::X86 => decode::<X86>(code, starts),
        CodeArch::X86_64 => decode::<X86_64>(code, starts),
        CodeArch::Arm64 => decode::<Arm64>(code, starts),
    }
}

/// Recover the request tail and the handle fields from the streaming
/// consumers in `code`, traced from the entries of the functions holding
/// them.
pub fn decode<I: Isa>(
    code: &[u8],
    starts: &FunctionStarts<'_>,
) -> Result<RequestLayout, &'static str> {
    let pointer = i64::from(I::POINTER);
    let (requests, handlers) = fields::<I>();
    // Each function holding a candidate call, with its end and its last
    // candidate.
    let mut functions: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    let slots = [HEADERS_SLOT * pointer, BODY_SLOT * pointer];
    for at in I::slot_calls(code, &slots, handlers.clone()) {
        if let Some((start, end)) = starts.bounds(at) {
            let entry = functions.entry(start).or_insert((end, at));
            entry.1 = entry.1.max(at);
        }
    }
    let mut headers = Vec::new();
    let mut bodies = Vec::new();
    for (start, (end, last)) in functions {
        let len = (last.saturating_add(TRACE_TAIL).min(end) - start).min(MAX_TRACE);
        let Some(body) = Body::new::<I>(code, start, len) else {
            continue;
        };
        for call in body.facts.iter().filter(|fact| fact.is_indirect_call()) {
            let found = match call.virtual_slot() {
                Some(slot) if slot == HEADERS_SLOT * pointer => &mut headers,
                Some(slot) if slot == BODY_SLOT * pointer => &mut bodies,
                _ => continue,
            };
            if let Some(fields) = consumer::<I>(&body, call, &requests, &handlers) {
                if !found.contains(&fields) {
                    found.push(fields);
                }
            }
        }
    }
    headers.retain(|fields| bodies.contains(fields));
    match headers[..] {
        [(request, handler)] => {
            layout::<I>(request, handler).ok_or("HTTP request handler slot is too low")
        }
        [] => Err("HTTP header and body consumers disagree"),
        _ => Err("HTTP request layout is ambiguous"),
    }
}

/// `(request field, handler field)` when `call` passes a handler loaded from
/// a request, itself loaded from the handle the call receives second.
fn consumer<I: Isa>(
    body: &Body,
    call: &Fact,
    requests: &Range<i64>,
    handlers: &Range<i64>,
) -> Option<(i64, i64)> {
    let Some(Origin::Loaded(handler_at)) = call.argument(0) else {
        return None;
    };
    let handler = load_at::<I>(body, handler_at)?;
    // The request, read from the handle: an argument's field, or a load
    // through another base.
    let (handle, request) = match handler.base.origin? {
        Origin::Field(argument, field) => (Origin::Argument(argument), field as i64),
        Origin::Loaded(request_at) => {
            let request = load_at::<I>(body, request_at)?;
            (request.base.origin?, request.displacement)
        }
        _ => return None,
    };
    (call.argument(1) == Some(handle)
        && requests.contains(&request)
        && handlers.contains(&handler.displacement)
        && handler.displacement % i64::from(I::POINTER) == 0)
        .then_some((request, handler.displacement))
}

/// Where builds put the request in the handle and the handler in the
/// request.
fn fields<I: Isa>() -> (Range<i64>, Range<i64>) {
    if I::POINTER == 8 {
        (0x58..0x90, 0xc0..0x140)
    } else {
        (0x40..0x60, 0x80..0x120)
    }
}

/// The pointer-sized load of the instruction at `offset`.
fn load_at<I: Isa>(body: &Body, offset: usize) -> Option<&Access> {
    let fact = body.facts.iter().find(|fact| fact.offset == offset)?;
    fact.loads()
        .find(|load| !load.float && load.size == I::POINTER && load.index.is_none())
}

/// The request tail below `handler`, and the handle fields from `request`.
fn layout<I: Isa>(request: i64, handler: i64) -> Option<RequestLayout> {
    let field = |distance: i64| usize::try_from(handler - distance).ok();
    let (host, path, body_data, body_size) = if I::POINTER == 8 {
        (0x60, 0x58, 0x48, 0x34)
    } else {
        (0x3c, 0x38, 0x30, 0x20)
    };
    Some(RequestLayout {
        host: field(host)?,
        path: field(path)?,
        body_data: field(body_data)?,
        body_size: field(body_size)?,
        download_handler: usize::try_from(handler).ok()?,
        job_request: usize::try_from(request).ok()?,
        job_response: usize::try_from(request + i64::from(I::POINTER)).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use iced_x86::code_asm::*;

    use super::*;

    /// Room given to each synthetic function.
    const FUNCTION: usize = 0x100;

    /// One function per slot, headers first, each in its own `FUNCTION`
    /// bytes.
    fn image<I: Isa>(
        function: impl Fn(i64) -> Vec<u8>,
        slots: [i64; 2],
    ) -> Result<RequestLayout, &'static str> {
        let mut code = Vec::new();
        for slot in slots {
            let mut bytes = function(slot);
            bytes.resize(FUNCTION, 0xCC);
            code.extend(bytes);
        }
        let starts = FunctionStarts::from(vec![0, FUNCTION]);
        decode::<I>(&code, &starts)
    }

    /// `handler->vtable[slot](handler, handle, ...)` with the handle in
    /// `rbx`, read from the first argument or from its field 0x10.
    fn x86_64(
        loaded_handle: bool,
        request: i32,
        handler: i32,
        passed: AsmRegister64,
    ) -> impl Fn(i64) -> Vec<u8> {
        move |slot| {
            let mut a = CodeAssembler::new(64).unwrap();
            a.push(rbx).unwrap();
            if loaded_handle {
                a.mov(rbx, qword_ptr(rdi + 0x10)).unwrap();
            } else {
                a.mov(rbx, rdi).unwrap();
            }
            a.mov(rax, qword_ptr(rbx + request)).unwrap();
            a.mov(rdi, qword_ptr(rax + handler)).unwrap();
            a.mov(rax, qword_ptr(rdi)).unwrap();
            a.mov(rsi, passed).unwrap();
            a.call(qword_ptr(rax + slot as i32)).unwrap();
            a.pop(rbx).unwrap();
            a.ret().unwrap();
            a.assemble(0).unwrap()
        }
    }

    const SLOTS64: [i64; 2] = [0x30, 0x38];

    #[test]
    fn reads_the_layout_through_an_argument_handle() {
        let layout = image::<X86_64>(x86_64(false, 0x68, 0xf0, rbx), SLOTS64).unwrap();
        assert_eq!(
            layout,
            RequestLayout {
                host: 0x90,
                path: 0x98,
                body_data: 0xa8,
                body_size: 0xbc,
                download_handler: 0xf0,
                job_request: 0x68,
                job_response: 0x70,
            }
        );
    }

    #[test]
    fn reads_the_layout_through_a_loaded_handle() {
        let layout = image::<X86_64>(x86_64(true, 0x70, 0xe8, rbx), SLOTS64).unwrap();
        assert_eq!((layout.job_request, layout.download_handler), (0x70, 0xe8));
        assert_eq!((layout.host, layout.body_size), (0x88, 0xb4));
    }

    #[test]
    fn rejects_consumers_that_disagree() {
        let headers = x86_64(false, 0x68, 0xf0, rbx);
        let body = x86_64(false, 0x68, 0xe8, rbx);
        let function = |slot| {
            if slot == SLOTS64[0] {
                headers(slot)
            } else {
                body(slot)
            }
        };
        assert_eq!(
            image::<X86_64>(function, SLOTS64),
            Err("HTTP header and body consumers disagree")
        );
    }

    #[test]
    fn rejects_a_call_not_given_the_handle() {
        assert_eq!(
            image::<X86_64>(x86_64(false, 0x68, 0xf0, rax), SLOTS64),
            Err("HTTP header and body consumers disagree")
        );
    }

    #[test]
    fn reads_the_i686_layout_from_pushed_arguments() {
        let function = |slot: i64| {
            let mut a = CodeAssembler::new(32).unwrap();
            a.push(ebx).unwrap();
            a.mov(ebx, dword_ptr(esp + 8)).unwrap();
            a.mov(ebx, dword_ptr(ebx + 0x10)).unwrap();
            a.mov(eax, dword_ptr(ebx + 0x50)).unwrap();
            a.mov(edx, dword_ptr(eax + 0xa0)).unwrap();
            a.mov(ecx, dword_ptr(edx)).unwrap();
            a.push(ebx).unwrap();
            a.push(edx).unwrap();
            a.call(dword_ptr(ecx + slot as i32)).unwrap();
            a.add(esp, 8).unwrap();
            a.pop(ebx).unwrap();
            a.ret().unwrap();
            a.assemble(0).unwrap()
        };
        let layout = image::<X86>(function, [0x18, 0x1c]).unwrap();
        assert_eq!(
            layout,
            RequestLayout {
                host: 0x64,
                path: 0x68,
                body_data: 0x70,
                body_size: 0x80,
                download_handler: 0xa0,
                job_request: 0x50,
                job_response: 0x54,
            }
        );
    }

    #[test]
    fn reads_the_arm64_layout() {
        let function = |slot: i64| {
            let words: [u32; 8] = [
                0xAA00_03F3,                             // mov x19, x0
                0xF940_3668,                             // ldr x8, [x19, #0x68]
                0xF940_7900,                             // ldr x0, [x8, #0xf0]
                0xF940_0009,                             // ldr x9, [x0]
                0xF940_0129 | ((slot as u32 / 8) << 10), // ldr x9, [x9, #slot]
                0xAA13_03E1,                             // mov x1, x19
                0xD63F_0120,                             // blr x9
                0xD65F_03C0,                             // ret
            ];
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        let layout = image::<Arm64>(function, SLOTS64).unwrap();
        assert_eq!((layout.job_request, layout.download_handler), (0x68, 0xf0));
        assert_eq!((layout.path, layout.body_data), (0x98, 0xa8));
    }
}
