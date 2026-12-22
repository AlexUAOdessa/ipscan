package domain

import (
	"cmp"
	"net/netip"
	"time"
)

// ScanKind — вид сканирования; соответствует ключам командной строки
// sweep, sweep -r, http, udp, tcp.
type ScanKind string

const (
	ScanICMP ScanKind = "icmp" // sweep: ICMP Echo (классический ping)
	ScanName ScanKind = "name" // sweep -r: ICMP Echo + обратный DNS (PTR)
	ScanHTTP ScanKind = "http" // http: TCP-подключение + HTTP HEAD
	ScanUDP  ScanKind = "udp"  // udp: проверка UDP-портов
	ScanTCP  ScanKind = "tcp"  // tcp: проверка TCP-портов (connect-scan)
)

// UsesPorts сообщает, работает ли сканирование с портами.
func (k ScanKind) UsesPorts() bool {
	return k == ScanHTTP || k == ScanUDP || k == ScanTCP
}

// Title — человекочитаемое название вида сканирования.
func (k ScanKind) Title() string {
	switch k {
	case ScanICMP:
		return "ICMP ping"
	case ScanName:
		return "ICMP ping + имена хостов (PTR)"
	case ScanHTTP:
		return "HTTP ping"
	case ScanUDP:
		return "UDP-сканирование портов"
	case ScanTCP:
		return "TCP-сканирование портов"
	}
	return string(k)
}

// State — состояние хоста или порта по результатам проверки.
type State uint8

const (
	StateUnknown      State = iota
	StateUp                 // хост ответил на ICMP Echo
	StateDown               // хост не ответил
	StateOpen               // порт открыт (TCP: соединение установлено; UDP: пришёл ответ)
	StateClosed             // порт закрыт (TCP RST или ICMP Port Unreachable)
	StateFiltered           // ответа нет: порт закрыт файрволом или хоста нет
	StateOpenFiltered       // UDP: ответа нет — порт открыт и молчит, либо фильтруется
)

var (
	stateCodes = [...]string{"unknown", "up", "down", "open", "closed", "filtered", "open|filtered"}
	stateNames = [...]string{"неизвестно", "доступен", "нет ответа", "открыт", "закрыт", "фильтруется", "открыт|фильтр"}
)

// Code — машинное имя состояния (используется в JSON).
func (s State) Code() string {
	if int(s) < len(stateCodes) {
		return stateCodes[s]
	}
	return stateCodes[0]
}

// String — имя состояния на русском (используется в текстовом выводе).
func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return stateNames[0]
}

// MarshalText позволяет encoding/json выводить состояние строкой.
func (s State) MarshalText() ([]byte, error) { return []byte(s.Code()), nil }

// Positive — «положительный» результат: хост доступен или порт открыт.
func (s State) Positive() bool { return s == StateUp || s == StateOpen }

// ProbeResult — результат одной проверки порта (TCP/UDP/HTTP).
type ProbeResult struct {
	State State
	RTT   time.Duration // время до ответа; 0, если ответа не было
	Info  string        // дополнительные сведения: статус HTTP, размер ответа, текст ошибки
}

// HostResult — одна строка итогового отчёта сканирования.
type HostResult struct {
	IP    netip.Addr
	Port  uint16 // 0 для проверок без портов (ICMP)
	State State
	RTT   time.Duration
	Name  string // имя хоста из PTR-записи (только для sweep -r)
	Info  string
}

// CompareHostResults задаёт порядок вывода: по IP, затем по порту.
// Сравниваются числовые значения, а не строки, поэтому 10.0.0.9 < 10.0.0.10.
func CompareHostResults(a, b HostResult) int {
	if c := a.IP.Compare(b.IP); c != 0 {
		return c
	}
	return cmp.Compare(a.Port, b.Port)
}

// ScanReport — итог сканирования.
type ScanReport struct {
	Kind        ScanKind
	Ports       []uint16      // проверенные порты (пусто для ICMP)
	Targets     uint64        // количество адресов
	Probes      uint64        // количество выполненных проверок (адрес × порт)
	Elapsed     time.Duration // длительность сканирования
	Interrupted bool          // сканирование прервано (Ctrl+C) — результаты неполные
	Results     []HostResult  // отсортированы CompareHostResults
}
