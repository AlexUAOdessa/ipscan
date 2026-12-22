// Команда netprobe — сканер сети и набор утилит диагностики для Windows и Linux.
//
// Точка входа намеренно минимальна: настраивает обработку Ctrl+C и передаёт
// управление пакету cli, где собираются зависимости. Справка: netprobe help.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"netprobe/internal/cli"
)

// version подставляется при сборке: go build -ldflags "-X main.version=1.0.0"
// (это делает Makefile, беря версию из git describe).
var version = "dev"

func main() {
	// Ctrl+C отменяет контекст: сканирование останавливается и выводит
	// уже собранные результаты, пинг — итоговую статистику.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	app := &cli.App{Version: version, Stdout: os.Stdout, Stderr: os.Stderr}
	code := app.Run(ctx, os.Args[1:])

	stop()
	os.Exit(code)
}
