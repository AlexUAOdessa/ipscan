package cli

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// options — общие ключи всех команд. Ключ, не относящийся к команде,
// просто игнорируется (например, -m для сканирования).
type options struct {
	timeout   time.Duration // -t   тайм-аут ответа (0 — значение по умолчанию команды)
	workers   int           // -w   параллельных проверок
	count     int           // -c   запросов для -pc
	interval  time.Duration // -i   интервал для -pc
	size      int           // -s   размер данных ICMP
	ttl       int           // -ttl TTL для -pc
	maxHops   int           // -m   максимум прыжков для -tr
	probes    int           // -q   запросов на прыжок для -tr
	noResolve bool          // -n   не определять имена в -tr
	dnsServer string        // -ns  DNS-сервер
	verbose   bool          // -v   подробный вывод
	json      bool          // -json
}

// parseOptions разбирает ключи и позиционные аргументы в любом порядке:
// "ipscan -sp 10.0.0.0/24:22 -t 500ms" и "ipscan -sp -t 500ms 10.0.0.0/24:22"
// равнозначны. Стандартный flag останавливается на первом позиционном
// аргументе, поэтому разбираем в цикле: ключи → аргумент → ключи → …
func parseOptions(args []string) (options, []string, error) {
	o := options{count: 4, interval: time.Second, maxHops: 30, probes: 3}

	fs := flag.NewFlagSet("ipscan", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // сообщения об ошибках формируем сами, по-русски
	fs.Var((*durationValue)(&o.timeout), "t", "")
	fs.IntVar(&o.workers, "w", 0, "")
	fs.IntVar(&o.count, "c", o.count, "")
	fs.Var((*durationValue)(&o.interval), "i", "")
	fs.IntVar(&o.size, "s", 0, "")
	fs.IntVar(&o.ttl, "ttl", 0, "")
	fs.IntVar(&o.maxHops, "m", o.maxHops, "")
	fs.IntVar(&o.probes, "q", o.probes, "")
	fs.BoolVar(&o.noResolve, "n", false, "")
	fs.StringVar(&o.dnsServer, "ns", "", "")
	fs.BoolVar(&o.verbose, "v", false, "")
	fs.BoolVar(&o.json, "json", false, "")

	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return o, nil, fmt.Errorf("неверный ключ: %s", translateFlagError(err))
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}

	switch {
	case o.workers < 0:
		return o, nil, fmt.Errorf("-w должно быть положительным")
	case o.size < 0 || o.size > 65500:
		return o, nil, fmt.Errorf("-s: размер данных должен быть от 0 до 65500")
	case o.ttl < 0 || o.ttl > 255:
		return o, nil, fmt.Errorf("-ttl: допустимо 1–255")
	case o.maxHops < 1 || o.maxHops > 255:
		return o, nil, fmt.Errorf("-m: допустимо 1–255")
	case o.probes < 1 || o.probes > 10:
		return o, nil, fmt.Errorf("-q: допустимо 1–10")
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
// миллисекунды ("300" = 300ms), как привычно по ping -w в Windows.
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
	s = strings.Replace(s, "for flag", "для ключа", 1)
	return s
}
