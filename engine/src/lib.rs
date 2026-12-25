//! Better Stack's VRL engine for the browser: compile one program, run it on one event.
//! Plain C ABI so no JS glue generator is needed: strings go in and out as (ptr, len).
use vrl::compiler::{compile, state::RuntimeState, Context, Function, Program, TargetValue, TimeZone};
use vrl::diagnostic::Formatter;
use vrl::value::{Secrets, Value};

static mut PROGRAMS: Vec<Program> = Vec::new();

/// Only what scrub-errors.py and the default grouping program call, so the rest of the standard library isn't linked.
fn functions() -> Vec<Box<dyn Function>> {
    use vrl::stdlib::*;
    vec![
        Box::new(Array), Box::new(Del), Box::new(EncodeJson), Box::new(Exists), Box::new(Filter), Box::new(ForEach), Box::new(IsArray),
        Box::new(Join), Box::new(Length), Box::new(MapValues), Box::new(Match), Box::new(Merge), Box::new(Object), Box::new(ParseJson),
        Box::new(Redact), Box::new(Replace), Box::new(Sha2), Box::new(Slice), Box::new(String), Box::new(ToString),
    ]
}

fn give(s: std::string::String) -> u64 {
    let b = s.into_bytes().into_boxed_slice();
    let (p, n) = (b.as_ptr() as u64, b.len() as u64);
    std::mem::forget(b);
    (p << 32) | n
}

#[no_mangle]
pub extern "C" fn alloc(n: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(n);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// # Safety
/// `p` and `n` must come from `alloc` or a value returned by this module.
#[no_mangle]
pub unsafe extern "C" fn dealloc(p: *mut u8, n: usize) {
    drop(Vec::from_raw_parts(p, 0, n));
}

unsafe fn text<'a>(p: *const u8, n: usize) -> &'a str {
    std::str::from_utf8(std::slice::from_raw_parts(p, n)).unwrap_or("")
}

/// Compiles a program. Returns JSON: {"id": n} or {"error": "..."}.
#[no_mangle]
#[allow(static_mut_refs)]
pub unsafe extern "C" fn program(p: *const u8, n: usize) -> u64 {
    let src = text(p, n);
    give(match compile(src, &functions()) {
        Ok(r) => {
            PROGRAMS.push(r.program);
            serde_json::json!({ "id": PROGRAMS.len() - 1 }).to_string()
        }
        Err(d) => serde_json::json!({ "error": Formatter::new(src, d).to_string() }).to_string(),
    })
}

/// Runs a compiled program on one event. Returns JSON: {"event": ...} or {"error": "..."}.
#[no_mangle]
#[allow(static_mut_refs)]
pub unsafe extern "C" fn run(id: usize, p: *const u8, n: usize) -> u64 {
    let json: serde_json::Value = match serde_json::from_str(text(p, n)) {
        Ok(v) => v,
        Err(e) => return give(serde_json::json!({ "error": e.to_string() }).to_string()),
    };
    let mut target = TargetValue { value: Value::from(json), metadata: Value::Object(Default::default()), secrets: Secrets::new() };
    let mut state = RuntimeState::default();
    let tz = TimeZone::default();
    let result = PROGRAMS[id].resolve(&mut Context::new(&mut target, &mut state, &tz));
    give(match result {
        Ok(_) => {
            let out: Result<serde_json::Value, _> = target.value.try_into();
            match out {
                Ok(v) => serde_json::json!({ "event": v }).to_string(),
                Err(e) => serde_json::json!({ "error": e.to_string() }).to_string(),
            }
        }
        Err(e) => serde_json::json!({ "error": e.to_string() }).to_string(),
    })
}
