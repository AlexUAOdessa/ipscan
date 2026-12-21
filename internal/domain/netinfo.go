package domain

import (
	"net"
	"net/netip"
	"time"
)

// Route — запись таблицы маршрутизации IPv4.
type Route struct {
	Destination netip.Prefix // сеть назначения, например 0.0.0.0/0 (маршрут по умолчанию)
	Gateway     netip.Addr   // следующий узел; невалиден для сетей, подключённых напрямую (on-link)
	Interface   string       // имя интерфейса
	IfAddr      netip.Addr   // IPv4-адрес интерфейса, через который уходит трафик
	Metric      int          // метрика: при равной длине префикса выигрывает меньшая
}

// OnLink — сеть доступна напрямую, без шлюза.
func (r Route) OnLink() bool { return !r.Gateway.IsValid() || r.Gateway.IsUnspecified() }

// RouteLookup — ответ на вопрос «каким маршрутом пойдёт трафик к хосту».
type RouteLookup struct {
	Host  string     // то, что ввёл пользователь (имя или IP)
	IP    netip.Addr // во что оно разрешилось
	Route Route
	Found bool
}

// Neighbor — запись ARP-таблицы (соответствие IP ↔ MAC в локальной сети).
type Neighbor struct {
	IP        netip.Addr
	MAC       net.HardwareAddr
	Interface string
	State     string // "dynamic", "static", "incomplete" или "other"
}

// NetInterface — сетевой интерфейс компьютера.
type NetInterface struct {
	Index int
	Name  string
	MAC   net.HardwareAddr
	MTU   int
	Up    bool
	Flags []string       // up, loopback, broadcast, multicast, pointtopoint, running
	Addrs []netip.Prefix // адреса с длиной префикса: 192.168.1.10/24, fe80::1/64
}

// MXRecord — почтовый сервер домена.
type MXRecord struct {
	Host string
	Pref uint16 // приоритет: чем меньше, тем предпочтительнее
}

// DNSReport — результат команды -dns.
type DNSReport struct {
	Query   string
	Server  string // DNS-сервер; пусто — системный
	Addrs   []netip.Addr
	CNAME   string
	MX      []MXRecord
	NS      []string
	TXT     []string
	PTR     []string          // для запросов по IP-адресу
	Errors  map[string]string // тип записи → ошибка (кроме «запись не найдена»)
	Elapsed time.Duration
}
