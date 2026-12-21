package domain

import (
	"context"
	"net/netip"
	"time"
)

// Интерфейсы этого файла — «порты» чистой архитектуры. Их объявляет ядро,
// а реализуют адаптеры из internal/adapter/*. Слой use case знает только
// об интерфейсах, поэтому реализацию можно заменить (например, на fake в
// тестах или на другую реализацию ICMP под конкретную ОС), не трогая логику.

// Pinger отправляет ICMP Echo Request и ждёт ответа.
//
// Реализация обязана быть безопасной для одновременного вызова из многих
// горутин: сканер вызывает Echo параллельно для сотен адресов.
//
// Отсутствие ответа — штатная ситуация: возвращается EchoResult со статусом
// EchoTimeout и nil-ошибкой. Ошибка возвращается только при локальном сбое
// (нет прав на сокет, отменён контекст и т. п.).
type Pinger interface {
	Echo(ctx context.Context, req EchoRequest) (EchoResult, error)
}

// PortProber проверяет один порт одного хоста (TCP, UDP или HTTP).
// Должен быть безопасен для параллельного использования.
type PortProber interface {
	Probe(ctx context.Context, ip netip.Addr, port uint16, timeout time.Duration) ProbeResult
}

// NameResolver — минимальный набор DNS-операций, нужный сканеру и
// трассировке: прямое разрешение имени в IPv4 и обратное (PTR).
type NameResolver interface {
	LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error)
	// Reverse возвращает первое имя из PTR-записи или "" (без ошибки), если записи нет.
	Reverse(ctx context.Context, ip netip.Addr) (string, error)
}

// DNSClient — полный набор DNS-запросов для команды -dns.
// Отсутствие записи — не ошибка: метод возвращает пустой результат и nil.
type DNSClient interface {
	LookupIP(ctx context.Context, host string) ([]netip.Addr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, host string) ([]MXRecord, error)
	LookupNS(ctx context.Context, host string) ([]string, error)
	LookupTXT(ctx context.Context, host string) ([]string, error)
	LookupPTR(ctx context.Context, ip netip.Addr) ([]string, error)
	Server() string // адрес используемого DNS-сервера; "" — системный
}

// SystemNetwork даёт доступ к сетевым настройкам ОС.
// Реализации различаются для Windows (iphlpapi.dll) и Linux (/proc/net).
type SystemNetwork interface {
	Interfaces() ([]NetInterface, error)
	Routes() ([]Route, error)
	Neighbors() ([]Neighbor, error)
}
