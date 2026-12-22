//! netprobe (Rust) — сканирование и диагностика сети для Windows и Linux.
//!
//! Слои (чистая архитектура, зависимости направлены внутрь):
//!   domain    — сущности и трейты-интерфейсы;
//!   usecase   — сценарии: сканирование, пинг, трассировка, DNS, маршруты;
//!   adapter   — реализации интерфейсов для ОС (ICMP, сокеты, DNS, таблицы);
//!   presenter — вывод: текст и JSON;
//!   input     — разбор целей и портов;
//!   cli       — подкоманды, ключи, справка и сборка зависимостей.
//!
//! Справка: netprobe help

mod adapter;
mod cli;
mod domain;
mod input;
mod platform;
mod presenter;
mod usecase;

fn main() {
    platform::install_interrupt_handler();
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(cli::run(&args));
}
