package domain

import (
	"net/netip"
	"time"
)

// EchoStatus — чем закончился один ICMP Echo Request.
type EchoStatus uint8

const (
	EchoTimeout      EchoStatus = iota // ответа не было за отведённое время
	EchoReply                          // получен Echo Reply от адресата
	EchoTimeExceeded                   // маршрутизатор ответил Time Exceeded (истёк TTL) — основа трассировки
	EchoUnreachable                    // получен Destination Unreachable
)

// String возвращает машинное имя статуса (используется в JSON).
func (s EchoStatus) String() string {
	switch s {
	case EchoReply:
		return "reply"
	case EchoTimeExceeded:
		return "ttl-exceeded"
	case EchoUnreachable:
		return "unreachable"
	}
	return "timeout"
}

// MarshalText позволяет encoding/json выводить статус строкой.
func (s EchoStatus) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// EchoRequest — параметры одного ICMP Echo Request.
type EchoRequest struct {
	Dst     netip.Addr    // адрес назначения (IPv4)
	TTL     int           // TTL пакета; 0 — значение по умолчанию ОС
	Size    int           // размер поля данных в байтах
	Timeout time.Duration // сколько ждать ответа
}

// EchoResult — ответ на один ICMP Echo Request.
type EchoResult struct {
	From   netip.Addr // кто ответил (адресат или промежуточный маршрутизатор); невалиден при тайм-ауте
	Status EchoStatus
	RTT    time.Duration
}

// PingReply — результат очередного запроса команды ping.
type PingReply struct {
	Seq    int
	Result EchoResult
	Err    error // локальная ошибка отправки (не путать с тайм-аутом)
}

// PingStats — итоговая статистика команды ping.
type PingStats struct {
	Target   netip.Addr
	Sent     int
	Received int
	Min      time.Duration
	Avg      time.Duration
	Max      time.Duration
	StdDev   time.Duration // стандартное отклонение RTT («джиттер», mdev в Linux ping)
}

// Loss возвращает процент потерянных пакетов.
func (s PingStats) Loss() float64 {
	if s.Sent == 0 {
		return 0
	}
	return float64(s.Sent-s.Received) * 100 / float64(s.Sent)
}

// HopHost — узел, ответивший на определённом шаге трассировки.
type HopHost struct {
	Addr netip.Addr
	Name string // имя из PTR-записи, если удалось определить
}

// TraceHop — один шаг (прыжок) трассировки: все ответы на пакеты с данным TTL.
type TraceHop struct {
	TTL         int
	Probes      []EchoResult // по одному на каждый отправленный запрос
	Hosts       []HopHost    // уникальные ответившие узлы (их может быть несколько при балансировке)
	Reached     bool         // ответил сам адресат — трассировка завершена
	Unreachable bool         // получен Destination Unreachable — дальше идти бессмысленно
}
