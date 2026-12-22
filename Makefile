# Makefile для сборки netprobe под Windows и Linux — три реализации:
#   Go   (основная)   — cmd/, internal/
#   C    (порт)       — C/
#   Rust (порт)       — rust/
#
# Работает с GNU make и в Linux, и в Windows (mingw32-make, make из Git for
# Windows / GnuWin32 / MSYS2).
#
# Go:
#   make            — проверки, тесты и сборка Go-версии (= make all)
#   make build      — сборка под текущую ОС в bin/
#   make windows    — сборка под Windows (amd64, 386, arm64)
#   make linux      — сборка под Linux (amd64, 386, arm64, arm)
#   make release    — все платформы сразу
#   make test       — тесты (make race — с детектором гонок, нужен cgo)
#   make vet        — статический анализ кода под Windows и Linux
#   make run ARGS="sweep 192.168.1.0/24"  — запуск без сборки бинарника
# C (нужен gcc; в Windows — MinGW-w64 с winpthreads):
#   make c          — сборка под текущую ОС: bin/netprobe-c(.exe)
#   make c-test     — тесты C-версии
#   make c-linux    — кросс-сборка под Linux, компилятор задаётся в CC_LINUX:
#                     make c-linux CC_LINUX="zig cc -target x86_64-linux-musl"
# Rust (нужен cargo):
#   make rust       — сборка под текущую ОС: bin/netprobe-rs(.exe)
#   make rust-test  — тесты Rust-версии
#   make rust-linux — статический бинарник под Linux (musl, компоновщик rust-lld);
#                     один раз: rustup target add x86_64-unknown-linux-musl
# Всё вместе:
#   make all-impl   — Go, C и Rust под текущую ОС;  make test-all — все тесты
#   make clean      — удалить bin/ и сборку Rust
#   make help       — список целей

APP     := netprobe
PKG     := ./cmd/netprobe
BIN_DIR := bin
GO      ?= go
CARGO   ?= cargo
# У make есть встроенное значение CC = cc (в MinGW такой команды нет):
# заменяем его на gcc, но значение из командной строки или окружения сохраняем.
ifeq ($(origin CC),default)
  CC := gcc
endif

# Версия берётся из git: тег, иначе хеш коммита; -dirty — есть незафиксированные изменения.
VERSION ?= $(or $(shell git describe --tags --always --dirty),dev)

# -s -w   — убрать отладочную информацию (бинарник меньше примерно на треть);
# -X      — вписать версию в переменную main.version;
# -trimpath — убрать из бинарника пути к исходникам на машине сборщика.
LDFLAGS     := -s -w -X main.version=$(VERSION)
BUILD_FLAGS := -trimpath -ldflags "$(LDFLAGS)"

# Расширение исполняемого файла текущей ОС и команды оболочки.
ifeq ($(OS),Windows_NT)
  HOST_EXT := .exe
  MKDIR     = powershell -NoProfile -Command "New-Item -ItemType Directory -Force '$(1)' | Out-Null"
  COPY      = powershell -NoProfile -Command "Copy-Item -Force '$(1)' '$(2)'"
  RMDIR     = powershell -NoProfile -Command "if (Test-Path '$(1)') { Remove-Item -Recurse -Force '$(1)' }"
else
  HOST_EXT :=
  MKDIR     = mkdir -p $(1)
  COPY      = cp -f $(1) $(2)
  RMDIR     = rm -rf $(1)
endif

WINDOWS_TARGETS := windows-amd64 windows-386 windows-arm64
LINUX_TARGETS   := linux-amd64 linux-386 linux-arm64 linux-arm

.PHONY: all build windows linux release test race vet vet-windows vet-linux fmt tidy run clean help \
        c c-test c-linux rust rust-test rust-linux all-impl test-all \
        $(WINDOWS_TARGETS) $(LINUX_TARGETS)

all: vet test build

# ================================================================== Go

## build: сборка под текущую ОС
build:
	$(GO) build $(BUILD_FLAGS) -o $(BIN_DIR)/$(APP)$(HOST_EXT) $(PKG)

## windows / linux / release: кросс-компиляция
windows: $(WINDOWS_TARGETS)
linux:   $(LINUX_TARGETS)
release: windows linux

# Цель вида <ос>-<архитектура>, например linux-arm64.
# GOOS/GOARCH передаются компилятору через переменные окружения
# (export на уровне цели работает одинаково в sh и в cmd.exe).
# CGO_ENABLED=0 даёт статический бинарник без зависимости от glibc —
# он запустится на любом дистрибутиве Linux.
$(WINDOWS_TARGETS) $(LINUX_TARGETS): export CGO_ENABLED := 0
$(WINDOWS_TARGETS) $(LINUX_TARGETS): export GOOS = $(word 1,$(subst -, ,$@))
$(WINDOWS_TARGETS) $(LINUX_TARGETS): export GOARCH = $(word 2,$(subst -, ,$@))
$(WINDOWS_TARGETS) $(LINUX_TARGETS):
	$(GO) build $(BUILD_FLAGS) -o $(BIN_DIR)/$(APP)-$@$(if $(filter windows-%,$@),.exe,) $(PKG)

## test: модульные тесты
test:
	$(GO) test ./...

## race: тесты с детектором гонок (требуется cgo и компилятор C)
race: export CGO_ENABLED := 1
race:
	$(GO) test -race ./...

## vet: статический анализ для обеих ОС (код с тегами сборки проверяется отдельно)
vet: vet-windows vet-linux
vet-windows: export GOOS := windows
vet-windows:
	$(GO) vet ./...
vet-linux: export GOOS := linux
vet-linux:
	$(GO) vet ./...

## fmt: форматирование кода
fmt:
	$(GO) fmt ./...

## tidy: привести в порядок go.mod / go.sum
tidy:
	$(GO) mod tidy

## run: запуск, аргументы — в ARGS
run:
	$(GO) run $(PKG) $(ARGS)

# =================================================================== C

C_SRC     := $(wildcard C/src/*.c)
C_LIB_SRC := $(filter-out C/src/main.c,$(C_SRC))
C_HDR     := $(wildcard C/src/*.h)
# Версия вписывается макросом NETPROBE_VERSION (см. C/src/cli.h).
CFLAGS    ?= -std=c11 -O2 -Wall -Wextra
C_DEFS    := -D_GNU_SOURCE -DNETPROBE_VERSION=\"$(VERSION)\"

ifeq ($(OS),Windows_NT)
  # Winsock, IP Helper (ICMP, маршруты, интерфейсы), DNS API; -static — без DLL MinGW.
  C_LIBS := -static -lws2_32 -liphlpapi -ldnsapi -lpthread -lm
else
  C_LIBS := -pthread -lm
endif

# Компилятор для кросс-сборки под Linux: в Linux достаточно gcc, из Windows —
# например, zig: make c-linux CC_LINUX="zig cc -target x86_64-linux-musl"
CC_LINUX ?= $(if $(filter Windows_NT,$(OS)),x86_64-linux-gnu-gcc,$(CC))

## c: C-версия под текущую ОС
c: $(BIN_DIR)/$(APP)-c$(HOST_EXT)

$(BIN_DIR)/$(APP)-c$(HOST_EXT): $(C_SRC) $(C_HDR)
	$(call MKDIR,$(BIN_DIR))
	$(CC) $(CFLAGS) $(C_DEFS) -s -o $@ $(C_SRC) $(C_LIBS)

## c-test: тесты C-версии
c-test:
	$(call MKDIR,$(BIN_DIR))
	$(CC) $(CFLAGS) $(C_DEFS) -o $(BIN_DIR)/$(APP)-c-test$(HOST_EXT) C/tests/test_main.c $(C_LIB_SRC) $(C_LIBS)
	$(BIN_DIR)/$(APP)-c-test$(HOST_EXT)

## c-linux: статическая C-версия под Linux
c-linux:
	$(call MKDIR,$(BIN_DIR))
	$(CC_LINUX) $(CFLAGS) $(C_DEFS) -static -s -o $(BIN_DIR)/$(APP)-c-linux-amd64 $(C_SRC) -pthread -lm

# ================================================================ Rust

RUST_DIR      := rust
RUST_LINUX    := x86_64-unknown-linux-musl
# Версия передаётся через переменную окружения (option_env! в rust/src/cli.rs).
rust rust-linux: export NETPROBE_VERSION := $(VERSION)
# Для Linux-цели компонуем встроенным rust-lld: внешний компоновщик не нужен,
# поэтому статический бинарник собирается и из Windows.
rust-linux: export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER := rust-lld

## rust: Rust-версия под текущую ОС
rust:
	$(CARGO) build --release --manifest-path $(RUST_DIR)/Cargo.toml
	$(call MKDIR,$(BIN_DIR))
	$(call COPY,$(RUST_DIR)/target/release/$(APP)$(HOST_EXT),$(BIN_DIR)/$(APP)-rs$(HOST_EXT))

## rust-test: тесты Rust-версии
rust-test:
	$(CARGO) test --release --manifest-path $(RUST_DIR)/Cargo.toml

## rust-linux: статическая Rust-версия под Linux x86-64
rust-linux:
	$(CARGO) build --release --manifest-path $(RUST_DIR)/Cargo.toml --target $(RUST_LINUX)
	$(call MKDIR,$(BIN_DIR))
	$(call COPY,$(RUST_DIR)/target/$(RUST_LINUX)/release/$(APP),$(BIN_DIR)/$(APP)-rs-linux-amd64)

# ============================================================ всё вместе

## all-impl: Go, C и Rust под текущую ОС
all-impl: build c rust

## test-all: тесты всех трёх реализаций
test-all: test c-test rust-test

## clean: удалить собранные файлы
clean:
	$(call RMDIR,$(BIN_DIR))
	$(call RMDIR,$(RUST_DIR)/target)

## help: список целей
help:
	@echo "Go:   all build windows linux release test race vet fmt tidy run"
	@echo "      отдельная платформа: $(WINDOWS_TARGETS) $(LINUX_TARGETS)"
	@echo "C:    c c-test c-linux (CC_LINUX=...)"
	@echo "Rust: rust rust-test rust-linux"
	@echo "Все:  all-impl test-all clean"
	@echo "Пример: make run ARGS=\"sweep 192.168.1.0/24\""
