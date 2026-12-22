package probe

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"netprobe/internal/domain"
)

// HTTP — «HTTP-пинг»: TCP-подключение к порту и запрос HEAD /.
// Помимо доступности сообщает статус ответа и заголовок Server
// (например «200 OK · nginx/1.24»). Для портов 443 и 8443 используется HTTPS
// (сертификат не проверяется — нам важна доступность, а не доверие).
type HTTP struct {
	client *http.Client
}

var _ domain.PortProber = (*HTTP)(nil)

// NewHTTP создаёт HTTP-проверку с собственным транспортом.
//
// Важно: транспорт НЕ использует системный прокси (Proxy: nil) — иначе мы
// проверяли бы доступность прокси, а не узлов локальной сети. Keep-alive
// выключен: каждое подключение — отдельная проверка.
func NewHTTP() *HTTP {
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // проверяем доступность, а не подлинность
	}
	return &HTTP{client: &http.Client{
		Transport: tr,
		// Не следуем перенаправлениям: 301/302 — тоже признак живого веб-сервера.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Probe выполняет проверку одного порта.
func (h *HTTP) Probe(ctx context.Context, ip netip.Addr, port uint16, timeout time.Duration) domain.ProbeResult {
	scheme := "http"
	if port == 443 || port == 8443 {
		scheme = "https"
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Отслеживаем, удалось ли хотя бы установить TCP-соединение, чтобы
	// отличать «порт закрыт» от «порт открыт, но там не HTTP».
	// Колбэк вызывается из горутины транспорта, поэтому флаг атомарный.
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				connected.Store(true)
			}
		},
	})

	url := scheme + "://" + netip.AddrPortFrom(ip, port).String() + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return domain.ProbeResult{State: domain.StateUnknown, Info: err.Error()}
	}
	req.Header.Set("User-Agent", "netprobe")

	start := time.Now()
	resp, err := h.client.Do(req)
	rtt := time.Since(start)
	if err != nil {
		if connected.Load() {
			return domain.ProbeResult{State: domain.StateOpen, RTT: rtt, Info: "нет HTTP-ответа: " + shortError(err)}
		}
		if isRefused(err) {
			return domain.ProbeResult{State: domain.StateClosed}
		}
		return domain.ProbeResult{State: domain.StateFiltered, Info: shortError(err)}
	}
	resp.Body.Close()

	info := resp.Status
	if srv := strings.TrimSpace(resp.Header.Get("Server")); srv != "" {
		info += " · " + srv
	}
	return domain.ProbeResult{State: domain.StateOpen, RTT: rtt, Info: info}
}
