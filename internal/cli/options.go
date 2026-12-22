package cli

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// options — ключи командной строки. Набор общий для всех подкоманд;
// ключ, не относящийся к команде, игнорируется (например, -m для tcp).
//
// Ключи сделаны по образцу привычных утилит:
//
//	-c, -i, -s, --ttl     как у ping в Linux
//	-m, -q, -n            как у traceroute
//	-p                    как у nmap и nc
//	-j                    как у make (число параллельных задач)
//
// У каждого ключа есть короткая и длинная форма: -t 500ms = --timeout=500ms.
type options struct {
	ports    string        // -p, --ports      список портов
	timeout  time.Duration // -t, --timeout    ожидание ответа (0 — по умолчанию команды)
	jobs     int           // -j, --jobs       параллельных проверок
	count    int           // -c, --count      запросов для ping
	interval time.Duration // -i, --interval   интервал ping
	size     int           // -s, --size       размер данных ICMP
	ttl      int           //     --ttl        TTL пакетов ping
	maxHops  int           // -m, --max-hops   максимум прыжков trace
	queries  int           // -q, --queries    запросов на прыжок trace
	numeric  bool          // -n, --numeric    trace: не определять имена узлов
	resolve  bool          // -r, --resolve    sweep: определять имена хостов (PTR)
	server   string        //     --server     DNS-сервер
	verbose  bool          // -v, --verbose    подробный вывод
	json     bool          //     --json       вывод в JSON
	help     bool          // -h, --help       справка по команде
}

// parseOptions разбирает ключи и позиционные аргументы в любом порядке:
// "netprobe tcp 10.0.0.0/24 -p 22 -t 500ms" = "netprobe tcp -p 22 -t 500ms 10.0.0.0/24".
//
// Стандартный пакет flag понимает и "-t", и "--t", и "--timeout=2s", но
// останавливается на первом позиционном аргументе, поэтому разбираем в
// цикле: ключи → аргумент → ключи → … Аргумент "--" завершает ключи.
func parseOptions(args []string) (options, []string, error) {
	o := options{count: 4, interval: time.Second, maxHops: 30, queries: 3}

	fs := flag.NewFlagSet("netprobe", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // сообщения об ошибках формируем сами, по-русски

	str := func(p *string, short, long string) {
		if short != "" {
			fs.StringVar(p, short, *p, "")
		}
		fs.StringVar(p, long, *p, "")
	}
	num := func(p *int, short, long string) {
		if short != "" {
			fs.IntVar(p, short, *p, "")
		}
		fs.IntVar(p, long, *p, "")
	}
	dur := func(p *time.Duration, short, long string) {
		fs.Var((*durationValue)(p), short, "")
		fs.Var((*durationValue)(p), long, "")
	}
	flg := func(p *bool, short, long string) {
		if short != "" {
			fs.BoolVar(p, short, false, "")
		}
		fs.BoolVar(p, long, false, "")
	}

	str(&o.ports, "p", "ports")
	dur(&o.timeout, "t", "timeout")
	num(&o.jobs, "j", "jobs")
	num(&o.count, "c", "count")
	dur(&o.interval, "i", "interval")
	num(&o.size, "s", "size")
	num(&o.ttl, "", "ttl")
	num(&o.maxHops, "m", "max-hops")
	num(&o.queries, "q", "queries")
	flg(&o.numeric, "n", "numeric")
	flg(&o.resolve, "r", "resolve")
	str(&o.server, "", "server")
	flg(&o.verbose, "v", "verbose")
	flg(&o.json, "", "json")
	flg(&o.help, "h", "help")

	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return o, nil, fmt.Errorf("неверный ключ: %s", translateFlagError(err))
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		// После "--" flag возвращает всё оставшееся как позиционные аргументы.
		if len(args) > 0 && len(rest) < len(args) && args[len(args)-len(rest)-1] == "--" {
			positional = append(positional, rest...)
			break
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}

	switch {
	case o.jobs < 0:
		return o, nil, fmt.Errorf("-j/--jobs: должно быть положительным")
	case o.size < 0 || o.size > 65500:
		return o, nil, fmt.Errorf("-s/--size: размер данных должен быть от 0 до 65500")
	case o.ttl < 0 || o.ttl > 255:
		return o, nil, fmt.Errorf("--ttl: допустимо 1–255")
	case o.maxHops < 1 || o.maxHops > 255:
		return o, nil, fmt.Errorf("-m/--max-hops: допустимо 1–255")
	case o.queries < 1 || o.queries > 10:
		return o, nil, fmt.Errorf("-q/--queries: допустимо 1–10")
	}
	return o, positional, nil
}

// timeoutOr возвращает -t или значение по умолчанию.
func (o options) timeoutOr(def time.Duration) time.Duration {
	if o.timeout > 0 {
		return o.timeout
	}
	return def
}

// durationValue — длительность для flag: "500ms", "2s" или просто число —
// миллисекунды ("300" = 300ms).
type durationValue time.Duration

func (d *durationValue) String() string { return time.Duration(*d).String() }

func (d *durationValue) Set(s string) error {
	if n, err := strconv.Atoi(s); err == nil {
		*d = durationValue(time.Duration(n) * time.Millisecond)
	} else {
		v, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("ожидается время, например 500ms, 2s или 300 (мс)")
		}
		*d = durationValue(v)
	}
	if *d <= 0 {
		return fmt.Errorf("время должно быть больше нуля")
	}
	return nil
}

func translateFlagError(err error) string {
	s := err.Error()
	s = strings.Replace(s, "flag provided but not defined:", "неизвестный ключ", 1)
	s = strings.Replace(s, "flag needs an argument:", "ключу нужно значение:", 1)
	s = strings.Replace(s, "invalid value", "неверное значение", 1)
	s = strings.Replace(s, "invalid boolean value", "неверное значение", 1)
	s = strings.Replace(s, "for flag", "для ключа", 1)
	return s
}
