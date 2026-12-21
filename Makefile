# Makefile для сборки ipscan под Windows и Linux.
#
# Работает с GNU make и в Linux, и в Windows (mingw32-make, make из Git for
# Windows / GnuWin32 / MSYS2). Кросс-компиляция встроена в Go: из любой ОС
# можно собрать бинарники для всех платформ, cgo не нужен.
#
# Основные цели:
#   make            — проверки, тесты и сборка под текущую ОС (= make all)
#   make build      — сборка под текущую ОС в bin/
#   make windows    — сборка под Windows (amd64, 386, arm64)
#   make linux      — сборка под Linux (amd64, 386, arm64, arm)
#   make release    — все платформы сразу
#   make test       — тесты (make race — с детектором гонок, нужен cgo)
#   make vet        — статический анализ кода под Windows и Linux
#   make run ARGS="-sl 192.168.1.0/24"  — запуск без сборки бинарника
#   make clean      — удалить bin/
#   make help       — список целей

APP     := ipscan
PKG     := ./cmd/ipscan
BIN_DIR := bin
GO      ?= go

# Версия берётся из git: тег, иначе хеш коммита; -dirty — есть незафиксированные изменения.
VERSION ?= $(or $(shell git describe --tags --always --dirty),dev)

# -s -w   — убрать отладочную информацию (бинарник меньше примерно на треть);
# -X      — вписать версию в переменную main.version;
# -trimpath — убрать из бинарника пути к исходникам на машине сборщика.
LDFLAGS     := -s -w -X main.version=$(VERSION)
BUILD_FLAGS := -trimpath -ldflags "$(LDFLAGS)"

# Расширение исполняемого файла текущей ОС.
ifeq ($(OS),Windows_NT)
  HOST_EXT := .exe
else
  HOST_EXT :=
endif

WINDOWS_TARGETS := windows-amd64 windows-386 windows-arm64
LINUX_TARGETS   := linux-amd64 linux-386 linux-arm64 linux-arm

.PHONY: all build windows linux release test race vet vet-windows vet-linux fmt tidy run clean help \
        $(WINDOWS_TARGETS) $(LINUX_TARGETS)

all: vet test build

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

## clean: удалить собранные файлы
clean:
ifeq ($(OS),Windows_NT)
	powershell -NoProfile -Command "if (Test-Path '$(BIN_DIR)') { Remove-Item -Recurse -Force '$(BIN_DIR)' }"
else
	rm -rf $(BIN_DIR)
endif

## help: список целей
help:
	@echo "Цели: all build windows linux release test race vet fmt tidy run clean"
	@echo "Отдельная платформа: $(WINDOWS_TARGETS) $(LINUX_TARGETS)"
	@echo "Пример: make run ARGS=\"-sl 192.168.1.0/24\""
