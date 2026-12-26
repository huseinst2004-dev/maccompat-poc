//! Symbol/import bridge skeleton (PoC item 3b, runtime half).
//!
//! STATUS: source only. Not compiled in the authoring environment (no Rust
//! toolchain there). Run `cargo test` on your machine first.
//!
//! Design: every Darwin symbol an image imports is resolved through
//! `Registry::resolve`. Order: user hook -> real implementation -> logged trap.
//! A missing symbol NEVER silently returns 0; it resolves to a trap that logs a
//! structured record and aborts the guest (fail loud, per the telemetry spec).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Guest-visible register file for a call, ABI-agnostic. The loader fills it
/// from SysV x86_64 (rdi,rsi,rdx,rcx,r8,r9) or AAPCS64 (x0..x7); note that
/// Darwin arm64 differs from AAPCS64 for variadic args (they go on the stack).
#[derive(Debug, Default, Clone)]
pub struct CallCtx { pub args: [u64; 8], pub ret: u64, pub errno: i32 }

pub type Thunk = Arc<dyn Fn(&mut CallCtx) -> Result<(), Trap> + Send + Sync>;

#[derive(Debug)]
pub enum Trap {
    /// Contract: symbol exists in Darwin but has no implementation here.
    Unimplemented { symbol: String },
    /// Guest passed something the translation layer cannot represent.
    Unsupported { symbol: String, why: &'static str },
}

#[derive(Default)]
pub struct Registry {
    impls: HashMap<String, Thunk>,
    hooks: HashMap<String, Thunk>,   // run INSTEAD of impl (test doubles, tracing)
    log: Mutex<Vec<String>>,         // one JSON line per event, see docs/ARCHITECTURE.md
}

impl Registry {
    pub fn new() -> Self { Self::default() }

    pub fn register(&mut self, sym: &str, f: Thunk) { self.impls.insert(sym.into(), f); }
    pub fn hook(&mut self, sym: &str, f: Thunk)     { self.hooks.insert(sym.into(), f); }

    /// Resolve `sym` (Mach-O names carry a leading underscore: "_write").
    pub fn resolve(&self, sym: &str) -> Thunk {
        if let Some(h) = self.hooks.get(sym).or_else(|| self.impls.get(sym)) {
            return h.clone();
        }
        let name = sym.to_string();
        Arc::new(move |_| Err(Trap::Unimplemented { symbol: name.clone() }))
    }

    pub fn call(&self, sym: &str, ctx: &mut CallCtx) -> Result<(), Trap> {
        let r = self.resolve(sym)(ctx);
        let line = match &r {
            Ok(()) => format!(r#"{{"ev":"call","sym":"{sym}","ret":{}}}"#, ctx.ret),
            Err(t) => format!(r#"{{"ev":"trap","sym":"{sym}","kind":"{:?}"}}"#, t),
        };
        self.log.lock().unwrap().push(line);
        r
    }
    pub fn drain_log(&self) -> Vec<String> { std::mem::take(&mut *self.log.lock().unwrap()) }
}

/// Example real implementation: Darwin `_getpid` -> Win32 GetCurrentProcessId.
/// (Kept platform-neutral here; the real build links windows-sys.)
pub fn install_baseline(r: &mut Registry) {
    r.register("_getpid", Arc::new(|c| { c.ret = std::process::id() as u64; Ok(()) }));
    // TODO(compat): _write must translate Darwin fd numbers (0/1/2 stable) and
    //   Darwin errno values (EAGAIN=35, not Linux 11) before returning to guest.
    // TODO(compat): _mach_absolute_time -> QueryPerformanceCounter scaled by
    //   mach_timebase_info numer/denom; guests cache the timebase.
    // TODO(compat): _dispatch_async / libdispatch -> needs a work-queue runtime.
    // TODO(compat): _objc_msgSend -> hand-written asm trampoline per ABI.
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn missing_symbol_traps_loudly() {
        let mut r = Registry::new(); install_baseline(&mut r);
        let mut c = CallCtx::default();
        assert!(matches!(r.call("_NSApplicationMain", &mut c), Err(Trap::Unimplemented{..})));
        assert!(r.drain_log()[0].contains(r#""ev":"trap""#));
    }
    #[test] fn hook_overrides_impl() {
        let mut r = Registry::new(); install_baseline(&mut r);
        r.hook("_getpid", Arc::new(|c| { c.ret = 4242; Ok(()) }));
        let mut c = CallCtx::default(); r.call("_getpid", &mut c).unwrap();
        assert_eq!(c.ret, 4242);
    }
}
