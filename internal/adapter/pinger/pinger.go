// Package pinger — адаптер, реализующий domain.Pinger (ICMP Echo).
//
// Реализации зависят от ОС и выбираются тегами сборки:
//
//   - pinger_windows.go — через IcmpSendEcho из iphlpapi.dll. Это тот же
//     механизм, что использует ping.exe/tracert.exe: работает БЕЗ прав
//     администратора и умеет задавать TTL (нужно для трассировки).
//
//   - pinger_unix.go (Linux и другие unix) — через один общий ICMP-сокет на
//     все запросы (golang.org/x/net/icmp). Сначала пробуется raw-сокет
//     (root или CAP_NET_RAW), при неудаче — «непривилегированный» ping-сокет
//     Linux (разрешён sysctl net.ipv4.ping_group_range).
//
// Прежний пакет fastping открывал отдельный raw-сокет на каждый пинг
// (при 50 горутинах — 50 сокетов, каждый из которых получал копии ВСЕХ
// ICMP-ответов). Теперь сокет один, а ответы раздаются ожидающим горутинам
// по номеру последовательности (seq) — это быстрее и экономнее.
package pinger

import "time"

// Options — параметры создания Pinger.
type Options struct {
	// RequireTTL требует, чтобы пингер умел задавать TTL и получать ICMP
	// Time Exceeded (нужно для трассировки). В Linux это возможно только
	// через raw-сокет (root/CAP_NET_RAW). В Windows игнорируется.
	RequireTTL bool
}

const defaultTimeout = time.Second

// payload формирует поле данных ICMP-пакета: "abcdefghijklmnopqrstuvw…",
// как у ping.exe в Windows.
func payload(size int) []byte {
	b := make([]byte, max(size, 0))
	for i := range b {
		b[i] = 'a' + byte(i%23)
	}
	return b
}
