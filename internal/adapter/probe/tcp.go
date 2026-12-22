// Package probe — адаптеры, реализующие domain.PortProber: проверка
// TCP-, UDP- и HTTP-портов. Работают через стандартный пакет net и не
// требуют особых прав ни в Windows, ни в Linux.
package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"netprobe/internal/domain"
)

// TCP — проверка TCP-порта полным подключением (connect scan).
//
//	соединение установлено → открыт
//	получен RST            → закрыт (хост жив, но порт не слушается)
//	тишина до тайм-аута    → фильтруется (файрвол или хоста нет)
type TCP struct{}

var _ domain.PortProber = TCP{}

// Probe выполняет проверку одного порта.
func (TCP) Probe(ctx context.Context, ip netip.Addr, port uint16, timeout time.Duration) domain.ProbeResult {
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(ip, port).String())
	if err != nil {
		st := dialState(err)
		if st == domain.StateClosed {
			return domain.ProbeResult{State: st} // RST — обычный ответ, пояснять нечего
		}
		return domain.ProbeResult{State: st, Info: shortError(err)}
	}
	rtt := time.Since(start)
	// Linger(0) закрывает соединение пакетом RST, а не FIN. Так не остаётся
	// сокетов в TIME_WAIT: при сканировании тысяч портов они иначе быстро
	// исчерпали бы локальные порты.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	conn.Close()
	return domain.ProbeResult{State: domain.StateOpen, RTT: rtt}
}

// dialState классифицирует ошибку подключения.
func dialState(err error) domain.State {
	if isRefused(err) {
		return domain.StateClosed
	}
	return domain.StateFiltered
}

// shortError возвращает суть ошибки без повторения адреса
// ("dial tcp4 10.0.0.1:80: i/o timeout" → "i/o timeout").
func shortError(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "тайм-аут" // одинаково с C- и Rust-версиями
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Err != nil {
		err = opErr.Err
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	return s
}
