package usecase

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"netprobe/internal/domain"
)

// Тесты use case не трогают сеть: адаптеры заменены подставными
// реализациями интерфейсов domain. В этом и польза чистой архитектуры —
// бизнес-логику можно проверить без прав root и без реальных хостов.

// fakeProber: порт 22 открыт у .1, порт 80 закрыт у всех, остальное молчит.
type fakeProber struct{}

func (fakeProber) Probe(_ context.Context, ip netip.Addr, port uint16, _ time.Duration) domain.ProbeResult {
	switch {
	case port == 22 && ip == netip.MustParseAddr("10.0.0.1"):
		return domain.ProbeResult{State: domain.StateOpen, RTT: time.Millisecond}
	case port == 80:
		return domain.ProbeResult{State: domain.StateClosed}
	}
	return domain.ProbeResult{State: domain.StateFiltered}
}

func targets(first, last string) domain.TargetSet {
	return domain.NewTargetSet([]domain.IPRange{{First: netip.MustParseAddr(first), Last: netip.MustParseAddr(last)}})
}

func TestScannerTCP(t *testing.T) {
	sc := &Scanner{TCP: fakeProber{}}
	rep, err := sc.Run(context.Background(), ScanOptions{
		Kind: domain.ScanTCP, Targets: targets("10.0.0.1", "10.0.0.9"), Ports: []uint16{22, 80, 443}, Workers: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Probes != 27 {
		t.Errorf("Probes = %d, ожидали 27", rep.Probes)
	}
	if len(rep.Results) != 1 || rep.Results[0].Port != 22 {
		t.Fatalf("ожидался один открытый порт, получили %+v", rep.Results)
	}

	// В подробном режиме видны все 27 проверок, отсортированные по IP и порту.
	rep, _ = sc.Run(context.Background(), ScanOptions{
		Kind: domain.ScanTCP, Targets: targets("10.0.0.1", "10.0.0.9"), Ports: []uint16{443, 22, 80}, Verbose: true,
	})
	if len(rep.Results) != 27 {
		t.Fatalf("verbose: %d результатов", len(rep.Results))
	}
	for i := 1; i < len(rep.Results); i++ {
		if domain.CompareHostResults(rep.Results[i-1], rep.Results[i]) > 0 {
			t.Fatal("результаты не отсортированы")
		}
	}
}

func TestScannerRequiresPorts(t *testing.T) {
	sc := &Scanner{TCP: fakeProber{}}
	if _, err := sc.Run(context.Background(), ScanOptions{Kind: domain.ScanTCP, Targets: targets("10.0.0.1", "10.0.0.1")}); err == nil {
		t.Error("ожидалась ошибка: не указаны порты")
	}
	if _, err := (&Scanner{}).Run(context.Background(), ScanOptions{Kind: domain.ScanICMP, Targets: targets("10.0.0.1", "10.0.0.1")}); err == nil {
		t.Error("ожидалась ошибка: не задан Pinger")
	}
}

func TestScannerCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := (&Scanner{TCP: fakeProber{}}).Run(ctx, ScanOptions{
		Kind: domain.ScanTCP, Targets: targets("10.0.0.0", "10.255.255.255"), Ports: []uint16{22},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Interrupted {
		t.Error("ожидался флаг Interrupted")
	}
}

func TestFilterUDP(t *testing.T) {
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	in := []domain.HostResult{
		{IP: a, Port: 53, State: domain.StateOpen},
		{IP: a, Port: 161, State: domain.StateOpenFiltered}, // хост живой — оставить
		{IP: a, Port: 99, State: domain.StateClosed},        // закрытые — убрать
		{IP: b, Port: 161, State: domain.StateOpenFiltered}, // хост молчит везде — убрать
	}
	out := filterUDP(in)
	if len(out) != 2 || out[0].Port != 53 || out[1].Port != 161 || out[1].IP != a {
		t.Errorf("получили %+v", out)
	}
}

// fakePinger отвечает по сценарию: адресат dst «находится» на hops-м прыжке.
type fakePinger struct {
	dst  netip.Addr
	hops int
}

func (f fakePinger) Echo(_ context.Context, req domain.EchoRequest) (domain.EchoResult, error) {
	if req.TTL > 0 && req.TTL < f.hops {
		if req.TTL == 2 {
			return domain.EchoResult{Status: domain.EchoTimeout}, nil // молчащий маршрутизатор
		}
		return domain.EchoResult{From: netip.AddrFrom4([4]byte{192, 168, 0, byte(req.TTL)}), Status: domain.EchoTimeExceeded, RTT: time.Millisecond}, nil
	}
	return domain.EchoResult{From: f.dst, Status: domain.EchoReply, RTT: time.Duration(req.TTL+1) * time.Millisecond}, nil
}

func TestTrace(t *testing.T) {
	dst := netip.MustParseAddr("8.8.8.8")
	var streamed int
	hops, reached, err := Trace(context.Background(), fakePinger{dst: dst, hops: 4}, nil, dst,
		TraceOptions{Probes: 2}, func(domain.TraceHop) { streamed++ })
	if err != nil || !reached {
		t.Fatalf("err=%v reached=%v", err, reached)
	}
	if len(hops) != 4 || streamed != 4 {
		t.Fatalf("прыжков %d, выведено %d", len(hops), streamed)
	}
	if len(hops[1].Hosts) != 0 || hops[0].Hosts[0].Addr.String() != "192.168.0.1" || hops[3].Hosts[0].Addr != dst {
		t.Errorf("неверные прыжки: %+v", hops)
	}
}

func TestPingStats(t *testing.T) {
	dst := netip.MustParseAddr("8.8.8.8")
	var replies int
	s := Ping(context.Background(), fakePinger{dst: dst}, dst,
		PingOptions{Count: 3, Interval: time.Millisecond}, func(domain.PingReply) { replies++ })
	if s.Sent != 3 || s.Received != 3 || replies != 3 || s.Loss() != 0 {
		t.Errorf("статистика %+v", s)
	}
	if s.Min != time.Millisecond || s.Max != time.Millisecond || s.StdDev != 0 {
		t.Errorf("RTT %+v", s)
	}
}

func TestSummarize(t *testing.T) {
	minV, avg, maxV, sd := summarize([]time.Duration{2 * time.Millisecond, 4 * time.Millisecond})
	if minV != 2*time.Millisecond || avg != 3*time.Millisecond || maxV != 4*time.Millisecond || sd != time.Millisecond {
		t.Errorf("min=%v avg=%v max=%v sd=%v", minV, avg, maxV, sd)
	}
}

func TestLookupRoute(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	routes := []domain.Route{
		{Destination: netip.MustParsePrefix("0.0.0.0/0"), Gateway: gw, Metric: 50},
		{Destination: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("10.8.0.1"), Metric: 10},
		{Destination: netip.MustParsePrefix("192.168.1.0/24"), Metric: 5},
		{Destination: netip.MustParsePrefix("192.168.0.0/16"), Metric: 1},
	}
	if r, _ := LookupRoute(routes, netip.MustParseAddr("192.168.1.77")); r.Destination.Bits() != 24 {
		t.Errorf("ожидался самый длинный префикс /24, получили %v", r.Destination)
	}
	if r, _ := LookupRoute(routes, netip.MustParseAddr("8.8.8.8")); r.Metric != 10 {
		t.Errorf("ожидался маршрут по умолчанию с меньшей метрикой, получили %+v", r)
	}
	if _, ok := LookupRoute(routes[2:], netip.MustParseAddr("8.8.8.8")); ok {
		t.Error("маршрута быть не должно")
	}
}
