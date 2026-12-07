// Minimal leveled logger: microsecond timestamps to stderr, zero dependencies.
use std::sync::atomic::{AtomicU8, Ordering};

pub static LEVEL: AtomicU8 = AtomicU8::new(2); // 0=error 1=warn 2=info 3=debug

pub fn set_level(l: u8) {
    LEVEL.store(l, Ordering::Relaxed);
}

pub fn enabled(l: u8) -> bool {
    l <= LEVEL.load(Ordering::Relaxed)
}

pub fn emit(tag: &str, args: std::fmt::Arguments) {
    use std::io::Write;
    let us = crate::util::mono_us();
    // one write per line: stderr is unbuffered and eprintln! writes each
    // piece on its own, which could interleave a stdout stats line inside a
    // WARN line when both streams are redirected to the same log file.
    let line = format!("[{:>10.3}ms {}] {}\n", us as f64 / 1000.0, tag, args);
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

#[macro_export]
macro_rules! log_error { ($($a:tt)*) => { if $crate::logx::enabled(0) { $crate::logx::emit("ERR ", format_args!($($a)*)); } } }
#[macro_export]
macro_rules! log_warn  { ($($a:tt)*) => { if $crate::logx::enabled(1) { $crate::logx::emit("WARN", format_args!($($a)*)); } } }
#[macro_export]
macro_rules! log_info  { ($($a:tt)*) => { if $crate::logx::enabled(2) { $crate::logx::emit("INFO", format_args!($($a)*)); } } }
#[macro_export]
macro_rules! log_debug { ($($a:tt)*) => { if $crate::logx::enabled(3) { $crate::logx::emit("DBG ", format_args!($($a)*)); } } }
