package cli

import (
	"fmt"
	"io"
	"strings"
)

// printHelp выводит общую справку: список команд и ключей.
func printHelp(w io.Writer, version string) {
	fmt.Fprintf(w, `netprobe %s — сканирование и диагностика сети для Windows и Linux

Использование:
  netprobe <команда> [ключи] [цель]
  netprobe help <команда>        подробная справка по команде

Сканирование:
`, version)
	for _, group := range [][]string{
		{"sweep", "tcp", "udp", "http"},
		{"ping", "trace", "dns"},
		{"route", "arp", "ifaces"},
	} {
		if group[0] == "ping" {
			fmt.Fprintln(w, "\nДиагностика:")
		}
		if group[0] == "route" {
			fmt.Fprintln(w, "\nСведения о системе:")
		}
		for _, name := range group {
			c := findCommand(name)
			fmt.Fprintf(w, "  %-26s %s\n", c.name+" "+c.args, c.summary)
		}
	}
	fmt.Fprint(w, `
Ключи:
  -p, --ports <список>    порты: 22,80,443 | 1-1024 | top (популярные)
  -t, --timeout <время>   ожидание ответа: 500ms, 2s или число мс
                          (по умолчанию: сканирование 1s, ping/trace 2s, dns 5s)
  -j, --jobs <N>          параллельных проверок при сканировании (256)
  -r, --resolve           sweep: определять имена хостов (PTR)
  -c, --count <N>         ping: число запросов (4; 0 — до Ctrl+C)
  -i, --interval <время>  ping: интервал между запросами (1s)
  -s, --size <байт>       размер данных ICMP-пакета (32)
      --ttl <N>           ping: TTL исходящих пакетов
  -m, --max-hops <N>      trace: максимум прыжков (30)
  -q, --queries <N>       trace: запросов на прыжок (3)
  -n, --numeric           trace: не определять имена узлов
      --server <адрес>    DNS-сервер для всех запросов (или @адрес в dns)
  -v, --verbose           показывать закрытые порты и неответившие хосты
      --json              вывод в формате JSON
  -h, --help              справка;   netprobe version — версия

Цели (элементы можно сочетать через запятую):
  192.168.0.10                 один адрес
  192.168.0.1,3,5,100          список (октеты — относительно предыдущего адреса)
  192.168.0.1-100              диапазон последнего октета
  192.168.0.0-192.168.3.255    произвольный диапазон
  192.168.0.0/24               сеть CIDR (без адреса сети и broadcast)
  example.com                  имя хоста
  Порты можно указать и через двоеточие: 192.168.0.1:22,80

Примеры:
  netprobe sweep 192.168.1.0/24
  netprobe sweep 192.168.1.1-254 -r -t 500ms
  netprobe tcp 192.168.1.1,10,20 -p 22,80,443,3389
  netprobe tcp 10.0.0.0/24 -p top -j 512
  netprobe udp 192.168.1.1 -p 53,123,161
  netprobe ping 8.8.8.8 -c 20 -i 200ms
  netprobe trace www.google.com
  netprobe dns example.com @1.1.1.1
  netprobe route 8.8.8.8
`)
}

// printCommandHelp выводит справку по одной команде.
func printCommandHelp(w io.Writer, c *command) {
	fmt.Fprintf(w, "netprobe %s %s\n\n%s\n", c.name, c.args, c.summary)
	if c.details != "" {
		fmt.Fprintf(w, "\n%s\n", strings.TrimSpace(c.details))
	}
	if len(c.aliases) > 0 {
		fmt.Fprintf(w, "\nУстаревшие псевдонимы: %s\n", strings.Join(c.aliases, ", "))
	}
}
