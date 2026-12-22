//! Различия Windows / unix, нужные всем слоям: флаг отмены по Ctrl+C.

use std::sync::atomic::{AtomicBool, Ordering};

/// Флаг отмены: выставляется по Ctrl+C / SIGTERM, проверяется сценариями.
pub static CANCEL: AtomicBool = AtomicBool::new(false);

/// Первый Ctrl+C — мягкая остановка (с выводом частичных результатов),
/// второй — немедленный выход с кодом 130.
#[cfg(windows)]
fn on_interrupt() {
    if CANCEL.swap(true, Ordering::SeqCst) {
        std::process::exit(130);
    }
}

#[cfg(windows)]
pub fn install_interrupt_handler() {
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler,
    };
    unsafe extern "system" fn handler(kind: u32) -> windows_sys::core::BOOL {
        if kind == CTRL_C_EVENT || kind == CTRL_BREAK_EVENT {
            on_interrupt();
            1
        } else {
            0
        }
    }
    unsafe {
        SetConsoleCtrlHandler(Some(handler), 1);
    }
}

#[cfg(unix)]
pub fn install_interrupt_handler() {
    extern "C" fn handler(_: libc::c_int) {
        // Внутри обработчика сигнала можно только атомарные операции и _exit.
        if CANCEL.swap(true, Ordering::SeqCst) {
            unsafe { libc::_exit(130) };
        }
    }
    unsafe {
        let h = handler as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::signal(libc::SIGINT, h);
        libc::signal(libc::SIGTERM, h);
    }
}

/// Убирает из текста ошибки std суффикс " (os error N)".
pub fn io_error_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(i) => s[..i].trim_end_matches('.').to_string(),
        None => s,
    }
}
