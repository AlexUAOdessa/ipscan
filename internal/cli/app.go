// Package cli — интерфейс командной строки и «точка сборки» (composition
// root) приложения.
//
// Здесь и только здесь создаются конкретные адаптеры (pinger, probe,
// resolver, sysnet) и внедряются в use case. Остальные слои знают друг о
// друге только через интерфейсы, поэтому зависимости направлены внутрь:
//
//	cli ─▶ usecase ─▶ domain ◀─ adapter
//	 └──▶ presenter ─────▶ domain
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"ipscan/internal/domain"
	"ipscan/internal/presenter"
)

// Presenter — то, куда команды выводят результаты. Реализации — в
// пакете presenter (текст и JSON).
type Presenter interface {
	Scan(domain.ScanReport)

	PingStart(host string, ip netip.Addr, size int)
	PingReply(domain.PingReply)
	PingDone(domain.PingStats)

	TraceStart(host string, ip netip.Addr, maxHops int)
	TraceHop(domain.TraceHop)
	TraceDone(reached bool)

	Routes([]domain.Route, *domain.RouteLookup)
	Neighbors([]domain.Neighbor)
	Interfaces([]domain.NetInterface)
	DNS(domain.DNSReport)
}

// App — приложение командной строки.
type App struct {
	Version string
	Stdout  io.Writer
	Stderr  io.Writer
}

// env — окружение выполнения одной команды.
type env struct {
	app  *App
	opts options
	args []string // позиционные аргументы (цели)
	out  Presenter
}

// command описывает команду: обработчик и сколько позиционных аргументов она принимает.
type command struct {
	minArgs, maxArgs int
	usage            string
	run              func(ctx context.Context, e *env) error
}

// commands — таблица команд. Чтобы добавить команду, достаточно добавить
// строку сюда и функцию-обработчик в commands.go.
var commands = map[string]command{
	"-sl":  {1, 1, "-sl <цели>", scanCmd(domain.ScanICMP)},
	"-sn":  {1, 1, "-sn <цели>", scanCmd(domain.ScanName)},
	"-sh":  {1, 1, "-sh <цели>[:порты]", scanCmd(domain.ScanHTTP)},
	"-su":  {1, 1, "-su <цели>[:порты]", scanCmd(domain.ScanUDP)},
	"-sp":  {1, 1, "-sp <цели>:<порты>", scanCmd(domain.ScanTCP)},
	"-pc":  {1, 1, "-pc <хост>", pingCmd},
	"-tr":  {1, 1, "-tr <хост>", traceCmd},
	"-dns": {1, 1, "-dns <имя|IP>", dnsCmd},
	"-rt":  {0, 1, "-rt [хост]", routesCmd},
	"-arp": {0, 0, "-arp", arpCmd},
	"-if":  {0, 0, "-if", ifCmd},
}

// Run выполняет команду и возвращает код завершения процесса:
// 0 — успех, 1 — ошибка выполнения, 2 — ошибка в аргументах.
func (a *App) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(a.Stderr, "Ошибка: укажите команду. Справка: ipscan /help")
		return 2
	}
	switch args[0] {
	case "/help", "/?", "-h", "-help", "--help", "help":
		printHelp(a.Stdout, a.Version)
		return 0
	case "-version", "--version", "version":
		fmt.Fprintln(a.Stdout, "ipscan", a.Version)
		return 0
	}

	cmd, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(a.Stderr, "Ошибка: неизвестная команда %q. Справка: ipscan /help\n", args[0])
		return 2
	}
	opts, positional, err := parseOptions(args[1:])
	if err == nil && (len(positional) < cmd.minArgs || len(positional) > cmd.maxArgs) {
		err = fmt.Errorf("использование: ipscan %s [ключи]", cmd.usage)
	}
	if err != nil {
		fmt.Fprintf(a.Stderr, "Ошибка: %v\n", err)
		return 2
	}

	var out Presenter = presenter.NewText(a.Stdout)
	if opts.json {
		out = presenter.NewJSON(a.Stdout)
	}

	e := &env{app: a, opts: opts, args: positional, out: out}
	if err := cmd.run(ctx, e); err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(a.Stderr, "Прервано.")
			return 130 // принятый код для завершения по Ctrl+C
		}
		fmt.Fprintf(a.Stderr, "Ошибка: %v\n", err)
		return 1
	}
	return 0
}
