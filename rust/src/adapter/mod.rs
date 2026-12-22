//! Адаптеры: реализации интерфейсов из `domain` для конкретной ОС.
//! Создаются только в `cli` (точке сборки зависимостей).

pub mod dns;
pub mod probe;

#[cfg(windows)]
mod pinger_windows;
#[cfg(windows)]
pub use pinger_windows::open as open_pinger;

#[cfg(unix)]
mod pinger_unix;
#[cfg(unix)]
pub use pinger_unix::open as open_pinger;

#[cfg(windows)]
#[path = "sysnet_windows.rs"]
pub mod sysnet;

#[cfg(unix)]
#[path = "sysnet_unix.rs"]
pub mod sysnet;
