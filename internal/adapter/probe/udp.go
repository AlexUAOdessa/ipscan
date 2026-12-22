package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"netprobe/internal/domain"
)

// UDP — проверка UDP-порта.
//
// У UDP нет установки соединения, поэтому отправляем датаграмму и смотрим,
// что вернётся:
//
//	пришли данные             → открыт
//	ICMP Port Unreachable     → закрыт (ОС сообщает об этом ошибкой чтения)
//	тишина до тайм-аута       → открыт|фильтр (сервис молчит или пакет отброшен)
//
// Чтобы «разговорить» популярные сервисы, для известных портов
// отправляется корректный запрос протокола (DNS, NTP, SNMP, NetBIOS, SSDP) —
// см. udp_payloads.go.
type UDP struct{}

var _ domain.PortProber = UDP{}

// Probe выполняет проверку одного порта.
func (UDP) Probe(ctx context.Context, ip netip.Addr, port uint16, timeout time.Duration) domain.ProbeResult {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp4", netip.AddrPortFrom(ip, port).String())
	if err != nil {
		return domain.ProbeResult{State: domain.StateFiltered, Info: shortError(err)}
	}
	defer conn.Close()

	// При отмене ctx (Ctrl+C) прерываем ожидание немедленно.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	start := time.Now()
	if _, err := conn.Write(udpPayload(port)); err != nil {
		if isPortUnreachable(err) {
			return domain.ProbeResult{State: domain.StateClosed}
		}
		return domain.ProbeResult{State: domain.StateFiltered, Info: shortError(err)}
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	switch {
	case err == nil:
		return domain.ProbeResult{State: domain.StateOpen, RTT: time.Since(start), Info: fmt.Sprintf("ответ %d байт", n)}
	case errors.Is(err, os.ErrDeadlineExceeded):
		return domain.ProbeResult{State: domain.StateOpenFiltered}
	case isPortUnreachable(err):
		return domain.ProbeResult{State: domain.StateClosed}
	}
	return domain.ProbeResult{State: domain.StateFiltered, Info: shortError(err)}
}
