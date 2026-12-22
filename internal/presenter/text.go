// Package presenter форматирует результаты use case для пользователя
// (слой «презентации» в чистой архитектуре). Две реализации:
//   - Text — таблицы для терминала, потоковый вывод пинга и трассировки;
//   - JSON — машиночитаемый вывод для скриптов (ключ --json).
//
// Обе реализуют интерфейс cli.Presenter. Ни одна не выполняет сетевых
// операций — только форматирует уже готовые данные.
package presenter

import (
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"netprobe/internal/domain"
)

// Text выводит результаты в виде, удобном для чтения в терминале.
type Text struct {
	w io.Writer
}

// NewText создаёт текстовый вывод в w (обычно os.Stdout).
func NewText(w io.Writer) *Text { return &Text{w: w} }

// table создаёт выравниватель колонок. tabwriter считает ширину в рунах,
// поэтому кириллица в заголовках выравнивается правильно.
func (t *Text) table() *tabwriter.Writer {
	return tabwriter.NewWriter(t.w, 0, 0, 2, ' ', 0)
}

// ---------- сканирование ----------

// Scan выводит отчёт сканирования.
func (t *Text) Scan(r domain.ScanReport) {
	found, showInfo := 0, false
	for _, h := range r.Results {
		if h.State.Positive() || h.Name != "" {
			found++
		}
		showInfo = showInfo || h.Info != ""
	}

	fmt.Fprint(t.w, r.Kind.Title())
	if len(r.Ports) > 0 {
		fmt.Fprintf(t.w, " (порты: %s)", FormatPorts(r.Ports))
	}
	fmt.Fprintf(t.w, "\nадресов: %d, проверок: %d, найдено: %d, время: %s\n",
		r.Targets, r.Probes, found, r.Elapsed.Round(time.Millisecond))
	if r.Interrupted {
		fmt.Fprintln(t.w, "Сканирование прервано — результаты неполные.")
	}
	if len(r.Results) == 0 {
		fmt.Fprintln(t.w, "Ничего не найдено.")
		return
	}
	fmt.Fprintln(t.w)

	usePorts := r.Kind.UsesPorts()
	showName := r.Kind == domain.ScanName

	tw := t.table()
	cols := []string{"IP"}
	if usePorts {
		cols = append(cols, "ПОРТ")
	}
	cols = append(cols, "СОСТОЯНИЕ", "ВРЕМЯ")
	if showName {
		cols = append(cols, "ИМЯ")
	}
	if showInfo {
		cols = append(cols, "СВЕДЕНИЯ")
	}
	fmt.Fprintln(tw, strings.Join(cols, "\t"))

	for _, h := range r.Results {
		row := []string{h.IP.String()}
		if usePorts {
			row = append(row, strconv.Itoa(int(h.Port))+portSuffix(r.Kind))
		}
		rtt := fmtRTT(h.RTT)
		if h.State.Positive() && h.RTT < 10*time.Microsecond {
			rtt = "<0.01 ms" // локальный хост отвечает быстрее точности измерения
		}
		row = append(row, h.State.String(), rtt)
		if showName {
			row = append(row, dash(h.Name))
		}
		if showInfo {
			row = append(row, h.Info)
		}
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	tw.Flush()
}

func portSuffix(k domain.ScanKind) string {
	if k == domain.ScanUDP {
		return "/udp"
	}
	return "/tcp"
}

// FormatPorts сжимает список портов: [22 80 81 82 443] → "22,80-82,443".
func FormatPorts(ports []uint16) string {
	var b strings.Builder
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 {
			j++
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(int(ports[i])))
		if j > i {
			b.WriteByte('-')
			b.WriteString(strconv.Itoa(int(ports[j])))
		}
		i = j + 1
	}
	return b.String()
}

// ---------- пинг ----------

// PingStart печатает заголовок перед серией пингов.
func (t *Text) PingStart(host string, ip netip.Addr, size int) {
	fmt.Fprintf(t.w, "Обмен пакетами с %s с %d байтами данных:\n", hostLabel(host, ip), size)
}

// PingReply печатает результат одного запроса.
func (t *Text) PingReply(r domain.PingReply) {
	res := r.Result
	switch {
	case r.Err != nil:
		fmt.Fprintf(t.w, "seq=%d: ошибка: %v\n", r.Seq, r.Err)
	case res.Status == domain.EchoReply:
		fmt.Fprintf(t.w, "Ответ от %s: seq=%d время=%s\n", res.From, r.Seq, fmtRTT(res.RTT))
	case res.Status == domain.EchoUnreachable:
		fmt.Fprintf(t.w, "Ответ от %s: seq=%d: заданный узел недоступен\n", addrOrDash(res.From), r.Seq)
	case res.Status == domain.EchoTimeExceeded:
		fmt.Fprintf(t.w, "Ответ от %s: seq=%d: превышен срок жизни (TTL)\n", addrOrDash(res.From), r.Seq)
	default:
		fmt.Fprintf(t.w, "seq=%d: превышен интервал ожидания\n", r.Seq)
	}
}

// PingDone печатает итоговую статистику.
func (t *Text) PingDone(s domain.PingStats) {
	fmt.Fprintf(t.w, "\n--- статистика для %s ---\n", s.Target)
	fmt.Fprintf(t.w, "пакетов: отправлено %d, получено %d, потеряно %d (%.1f%% потерь)\n",
		s.Sent, s.Received, s.Sent-s.Received, s.Loss())
	if s.Received > 0 {
		fmt.Fprintf(t.w, "RTT мин/сред/макс/откл = %s/%s/%s/%s мс\n", ms(s.Min), ms(s.Avg), ms(s.Max), ms(s.StdDev))
	}
}

// ---------- трассировка ----------

// TraceStart печатает заголовок трассировки.
func (t *Text) TraceStart(host string, ip netip.Addr, maxHops int) {
	fmt.Fprintf(t.w, "Трассировка маршрута к %s, максимум %d прыжков:\n\n", hostLabel(host, ip), maxHops)
}

// TraceHop печатает строку прыжка в стиле tracert:
//
//	3    12.1 ms    11.8 ms     *       10.0.0.1 (gw.example.net)
func (t *Text) TraceHop(h domain.TraceHop) {
	var b strings.Builder
	fmt.Fprintf(&b, "%3d ", h.TTL)
	for _, p := range h.Probes {
		if p.Status == domain.EchoTimeout {
			fmt.Fprintf(&b, " %10s", "*")
		} else {
			fmt.Fprintf(&b, " %10s", fmtRTT(p.RTT))
		}
	}
	b.WriteString("   ")
	if len(h.Hosts) == 0 {
		b.WriteString("превышен интервал ожидания")
	}
	for i, hh := range h.Hosts {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(hh.Addr.String())
		if hh.Name != "" {
			fmt.Fprintf(&b, " (%s)", hh.Name)
		}
	}
	if h.Unreachable && !h.Reached {
		b.WriteString("  !узел недоступен")
	}
	fmt.Fprintln(t.w, b.String())
}

// TraceDone печатает итог трассировки.
func (t *Text) TraceDone(reached bool) {
	if reached {
		fmt.Fprintln(t.w, "\nТрассировка завершена.")
	} else {
		fmt.Fprintln(t.w, "\nУзел назначения не достигнут.")
	}
}

// ---------- сведения о системе ----------

// Routes печатает таблицу маршрутизации или, если задан lookup, —
// только маршрут к указанному хосту.
func (t *Text) Routes(routes []domain.Route, lookup *domain.RouteLookup) {
	if lookup != nil {
		label := hostLabel(lookup.Host, lookup.IP)
		if !lookup.Found {
			fmt.Fprintf(t.w, "Маршрут к %s не найден (нет маршрута по умолчанию?).\n", label)
			return
		}
		r := lookup.Route
		fmt.Fprintf(t.w, "Маршрут к %s:\n", label)
		fmt.Fprintf(t.w, "  сеть назначения: %s\n", r.Destination)
		fmt.Fprintf(t.w, "  шлюз:            %s\n", gateway(r))
		fmt.Fprintf(t.w, "  интерфейс:       %s (%s)\n", r.Interface, addrOrDash(r.IfAddr))
		fmt.Fprintf(t.w, "  метрика:         %d\n", r.Metric)
		return
	}
	if len(routes) == 0 {
		fmt.Fprintln(t.w, "Таблица маршрутизации пуста.")
		return
	}
	tw := t.table()
	fmt.Fprintln(tw, "НАЗНАЧЕНИЕ\tШЛЮЗ\tИНТЕРФЕЙС\tАДРЕС ИНТЕРФЕЙСА\tМЕТРИКА")
	for _, r := range routes {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\n", r.Destination, gateway(r), r.Interface, addrOrDash(r.IfAddr), r.Metric)
	}
	tw.Flush()
}

func gateway(r domain.Route) string {
	if r.OnLink() {
		return "в канале"
	}
	return r.Gateway.String()
}

// Neighbors печатает ARP-таблицу.
func (t *Text) Neighbors(nb []domain.Neighbor) {
	if len(nb) == 0 {
		fmt.Fprintln(t.w, "ARP-таблица пуста.")
		return
	}
	tw := t.table()
	fmt.Fprintln(tw, "IP\tMAC\tТИП\tИНТЕРФЕЙС")
	for _, n := range nb {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", n.IP, dash(n.MAC.String()), neighborState(n.State), n.Interface)
	}
	tw.Flush()
}

func neighborState(s string) string {
	switch s {
	case "dynamic":
		return "динамический"
	case "static":
		return "статический"
	case "incomplete":
		return "неполный"
	}
	return "другой"
}

// Interfaces печатает список сетевых интерфейсов.
func (t *Text) Interfaces(ifs []domain.NetInterface) {
	for i, ifc := range ifs {
		if i > 0 {
			fmt.Fprintln(t.w)
		}
		state := "отключён"
		if ifc.Up {
			state = "включён"
		}
		fmt.Fprintf(t.w, "[%d] %s — %s", ifc.Index, ifc.Name, state)
		if ifc.MTU > 0 { // у loopback в Windows MTU = -1
			fmt.Fprintf(t.w, ", MTU %d", ifc.MTU)
		}
		if len(ifc.MAC) > 0 {
			fmt.Fprintf(t.w, ", MAC %s", ifc.MAC)
		}
		fmt.Fprintln(t.w)
		if len(ifc.Flags) > 0 {
			fmt.Fprintf(t.w, "    флаги:  %s\n", strings.Join(ifc.Flags, ", "))
		}
		for _, a := range ifc.Addrs {
			fmt.Fprintf(t.w, "    адрес:  %s\n", a)
		}
	}
}

// DNS печатает результат DNS-запросов.
func (t *Text) DNS(r domain.DNSReport) {
	server := r.Server
	if server == "" {
		server = "системный"
	}
	fmt.Fprintf(t.w, "DNS: %s (сервер: %s, время: %s)\n\n", r.Query, server, r.Elapsed.Round(time.Millisecond))

	tw := t.table()
	empty := true
	row := func(kind, value string) {
		fmt.Fprintf(tw, "%s\t%s\n", kind, value)
		empty = false
	}
	for _, a := range r.Addrs {
		if a.Is4() {
			row("A", a.String())
		} else {
			row("AAAA", a.String())
		}
	}
	if r.CNAME != "" {
		row("CNAME", r.CNAME)
	}
	for _, m := range r.MX {
		row("MX", fmt.Sprintf("%d %s", m.Pref, m.Host))
	}
	for _, n := range r.NS {
		row("NS", n)
	}
	for _, x := range r.TXT {
		row("TXT", strconv.Quote(x))
	}
	for _, p := range r.PTR {
		row("PTR", p)
	}
	for kind, err := range r.Errors {
		row(kind, "ошибка: "+err)
	}
	tw.Flush()
	if empty {
		fmt.Fprintln(t.w, "Записи не найдены.")
	}
}

// ---------- вспомогательные функции ----------

// fmtRTT форматирует время ответа в миллисекундах с двумя знаками.
func fmtRTT(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	return ms(d) + " ms"
}

func ms(d time.Duration) string {
	return strconv.FormatFloat(float64(d)/float64(time.Millisecond), 'f', 2, 64)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func addrOrDash(a netip.Addr) string {
	if !a.IsValid() {
		return "-"
	}
	return a.String()
}

// hostLabel: "example.com [93.184.216.34]" или просто "8.8.8.8".
func hostLabel(host string, ip netip.Addr) string {
	if host == "" || host == ip.String() {
		return ip.String()
	}
	return host + " [" + ip.String() + "]"
}
