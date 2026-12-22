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

	"netprobe/internal/domain"
	"netprobe/internal/presenter"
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
	args []string // позиционные аргументы
	out  Presenter
}

// command описывает подкоманду.
type command struct {
	name             string
	args             string   // синтаксис аргументов для справки
	summary          string   // одна строка для общего списка
	details          string   // подробности для «netprobe help <команда>»
	aliases          []string // устаревшие ключи-команды прежних версий (-sl, -sp, …)
	minArgs, maxArgs int
	run              func(ctx context.Context, e *env) error
}

// commands — таблица подкоманд. Чтобы добавить команду, достаточно
// добавить запись сюда и функцию-обработчик в commands.go.
var commands = []command{
	{
		name: "sweep", args: "<цели>", summary: "ICMP-пинг диапазона: какие хосты в сети",
		details: `
Отправляет ICMP Echo на все адреса и показывает ответившие.
С ключом -r дополнительно определяет имена хостов (PTR-записи DNS) и
показывает также хосты, которые не отвечают на пинг, но имеют имя.

Ключи: -r, -t, -j, -s, -v, --server, --json

Примеры:
  netprobe sweep 192.168.1.0/24
  netprobe sweep 192.168.1.1-254 -r`,
		aliases: []string{"-sl", "-sn (= sweep -r)"},
		minArgs: 1, maxArgs: 1, run: sweepCmd,
	},
	{
		name: "tcp", args: "<цели> -p <порты>", summary: "сканирование TCP-портов",
		details: `
Полное TCP-подключение к каждому порту (connect scan).
  открыт       — соединение установлено
  закрыт       — хост ответил RST (виден с -v)
  фильтруется  — ответа нет: файрвол или хоста нет (виден с -v)

Ключи: -p, -t, -j, -v, --json

Примеры:
  netprobe tcp 192.168.1.1 -p 1-1024
  netprobe tcp 10.0.0.0/24 -p top -j 512`,
		aliases: []string{"-sp"},
		minArgs: 1, maxArgs: 1, run: scanCmd(domain.ScanTCP),
	},
	{
		name: "udp", args: "<цели> -p <порты>", summary: "сканирование UDP-портов",
		details: `
Отправляет датаграмму на каждый порт. Для DNS (53), NTP (123), NetBIOS (137),
SNMP (161) и SSDP (1900) — настоящий запрос протокола, чтобы сервис ответил.
  открыт         — пришёл ответ
  открыт|фильтр  — ответа нет (показывается только для «живых» хостов)
  закрыт         — ICMP Port Unreachable (виден с -v)

Ключи: -p, -t, -j, -v, --json

Пример:
  netprobe udp 192.168.1.1 -p 53,123,161`,
		aliases: []string{"-su"},
		minArgs: 1, maxArgs: 1, run: scanCmd(domain.ScanUDP),
	},
	{
		name: "http", args: "<цели> [-p <порты>]", summary: "HTTP-пинг: статус и сервер (порт 80 по умолчанию)",
		details: `
Подключается к порту и отправляет HEAD /. Показывает статус ответа и
заголовок Server, например «200 OK · nginx». Порты 443 и 8443 — HTTPS
(сертификат не проверяется).

Ключи: -p, -t, -j, -v, --json

Пример:
  netprobe http 192.168.1.0/24 -p 80,8080,443`,
		aliases: []string{"-sh"},
		minArgs: 1, maxArgs: 1, run: scanCmd(domain.ScanHTTP),
	},
	{
		name: "ping", args: "<хост>", summary: "пинг со статистикой: потери, мин/сред/макс/откл",
		details: `
Как системный ping: серия ICMP-запросов и итоговая статистика.
Ctrl+C останавливает серию и выводит статистику.

Ключи: -c (4; 0 — бесконечно), -i (1s), -t (2s), -s (32), --ttl, --json

Пример:
  netprobe ping 8.8.8.8 -c 20 -i 200ms`,
		aliases: []string{"-pc"},
		minArgs: 1, maxArgs: 1, run: pingCmd,
	},
	{
		name: "trace", args: "<хост>", summary: "трассировка маршрута (как tracert / traceroute)",
		details: `
Отправляет ICMP Echo с TTL = 1, 2, 3… и показывает маршрутизаторы на пути.
В Linux нужен root или право CAP_NET_RAW: sudo setcap cap_net_raw+ep ./netprobe

Ключи: -m (30), -q (3), -t (2s), -n, -s, --server, --json

Пример:
  netprobe trace www.google.com -q 1`,
		aliases: []string{"-tr"},
		minArgs: 1, maxArgs: 1, run: traceCmd,
	},
	{
		name: "dns", args: "<имя|IP> [@сервер]", summary: "DNS-запросы: A/AAAA, CNAME, MX, NS, TXT; для IP — PTR",
		details: `
Запрашивает основные записи домена. Для IP-адреса — имя из обратной зоны.
Сервер можно указать как @адрес (в стиле dig) или ключом --server.

Ключи: --server, -t (5s), --json

Примеры:
  netprobe dns example.com
  netprobe dns example.com @1.1.1.1
  netprobe dns 8.8.8.8`,
		aliases: []string{"-dns"},
		minArgs: 1, maxArgs: 2, run: dnsCmd,
	},
	{
		name: "route", args: "[хост]", summary: "таблица маршрутизации IPv4; с хостом — выбранный маршрут",
		details: `
Без аргумента — вся таблица маршрутизации (как route print / ip route).
С хостом — какой маршрут, шлюз и интерфейс будут использованы (как ip route get).

Ключи: --json

Пример:
  netprobe route 8.8.8.8`,
		aliases: []string{"-rt"},
		minArgs: 0, maxArgs: 1, run: routesCmd,
	},
	{
		name: "arp", summary: "ARP-таблица: соответствие IP ↔ MAC в локальной сети",
		details: "Ключи: --json",
		aliases: []string{"-arp"},
		minArgs: 0, maxArgs: 0, run: arpCmd,
	},
	{
		name: "ifaces", summary: "сетевые интерфейсы: адреса, MAC, MTU, состояние",
		details: "Ключи: --json",
		aliases: []string{"if", "-if"},
		minArgs: 0, maxArgs: 0, run: ifCmd,
	},
}

// findCommand ищет команду по имени или псевдониму.
func findCommand(name string) *command {
	for i := range commands {
		c := &commands[i]
		if c.name == name {
			return c
		}
		for _, a := range c.aliases {
			if a == name {
				return c
			}
		}
	}
	return nil
}

// Run выполняет команду и возвращает код завершения процесса:
// 0 — успех, 1 — ошибка выполнения, 2 — ошибка в аргументах, 130 — Ctrl+C.
func (a *App) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		printHelp(a.Stderr, a.Version)
		return 2
	}
	name := args[0]
	switch name {
	case "help", "-h", "--help", "/help", "/?":
		if len(args) > 1 {
			if c := findCommand(args[1]); c != nil {
				printCommandHelp(a.Stdout, c)
				return 0
			}
			fmt.Fprintf(a.Stderr, "Ошибка: неизвестная команда %q\n", args[1])
			return 2
		}
		printHelp(a.Stdout, a.Version)
		return 0
	case "version", "--version", "-V":
		fmt.Fprintln(a.Stdout, "netprobe", a.Version)
		return 0
	}

	cmd := findCommand(name)
	if cmd == nil {
		fmt.Fprintf(a.Stderr, "Ошибка: неизвестная команда %q. Список команд: netprobe help\n", name)
		return 2
	}
	opts, positional, err := parseOptions(args[1:])
	if err == nil && opts.help {
		printCommandHelp(a.Stdout, cmd)
		return 0
	}
	// Прежний ключ -sn означал «пинг + имена»: это sweep с -r.
	if name == "-sn" {
		opts.resolve = true
	}
	if err == nil && (len(positional) < cmd.minArgs || len(positional) > cmd.maxArgs) {
		err = fmt.Errorf("использование: netprobe %s %s [ключи]. Подробнее: netprobe help %s", cmd.name, cmd.args, cmd.name)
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
			return 130
		}
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintf(a.Stderr, "Ошибка: %v\n", err)
			return 2
		}
		fmt.Fprintf(a.Stderr, "Ошибка: %v\n", err)
		return 1
	}
	return 0
}

// usageError — ошибка в аргументах (код выхода 2, а не 1).
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }
