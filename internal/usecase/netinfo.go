package usecase

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"netprobe/internal/domain"
)

// NetInfo — сценарии получения сетевых сведений системы (route, arp, ifaces).
// Данные берутся из SystemNetwork, здесь — сортировка и выбор маршрута.
type NetInfo struct {
	Sys domain.SystemNetwork
}

// Routes возвращает таблицу маршрутизации, отсортированную по сети
// назначения (как route print / ip route).
func (n NetInfo) Routes() ([]domain.Route, error) {
	routes, err := n.Sys.Routes()
	if err != nil {
		return nil, err
	}
	slices.SortFunc(routes, func(a, b domain.Route) int {
		if c := a.Destination.Addr().Compare(b.Destination.Addr()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Destination.Bits(), b.Destination.Bits()); c != 0 {
			return c
		}
		return cmp.Compare(a.Metric, b.Metric)
	})
	return routes, nil
}

// LookupRoute выбирает маршрут, по которому пойдёт трафик к ip, тем же
// правилом, что и ядро ОС: самый длинный совпадающий префикс, при равенстве —
// наименьшая метрика.
func LookupRoute(routes []domain.Route, ip netip.Addr) (domain.Route, bool) {
	var (
		best  domain.Route
		found bool
	)
	for _, r := range routes {
		if !r.Destination.IsValid() || !r.Destination.Contains(ip) {
			continue
		}
		if !found ||
			r.Destination.Bits() > best.Destination.Bits() ||
			(r.Destination.Bits() == best.Destination.Bits() && r.Metric < best.Metric) {
			best, found = r, true
		}
	}
	return best, found
}

// Neighbors возвращает ARP-таблицу, отсортированную по интерфейсу и IP.
func (n NetInfo) Neighbors() ([]domain.Neighbor, error) {
	nb, err := n.Sys.Neighbors()
	if err != nil {
		return nil, err
	}
	slices.SortFunc(nb, func(a, b domain.Neighbor) int {
		if c := cmp.Compare(a.Interface, b.Interface); c != 0 {
			return c
		}
		return a.IP.Compare(b.IP)
	})
	return nb, nil
}

// Interfaces возвращает сетевые интерфейсы в порядке индексов.
func (n NetInfo) Interfaces() ([]domain.NetInterface, error) {
	ifs, err := n.Sys.Interfaces()
	if err != nil {
		return nil, err
	}
	slices.SortFunc(ifs, func(a, b domain.NetInterface) int { return cmp.Compare(a.Index, b.Index) })
	return ifs, nil
}

// InspectDNS выполняет набор DNS-запросов для команды dns.
//
// Если query — IP-адрес, запрашивается только PTR (обратная зона).
// Иначе параллельно запрашиваются A/AAAA, CNAME, MX, NS и TXT.
func InspectDNS(ctx context.Context, c domain.DNSClient, query string, timeout time.Duration) domain.DNSReport {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rep := domain.DNSReport{Query: query, Server: c.Server(), Errors: map[string]string{}}
	start := time.Now()
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	// run выполняет один запрос в своей горутине и запоминает ошибку.
	run := func(kind string, f func() error) {
		wg.Go(func() {
			if err := f(); err != nil {
				mu.Lock()
				rep.Errors[kind] = err.Error()
				mu.Unlock()
			}
		})
	}

	if ip, err := netip.ParseAddr(query); err == nil {
		run("PTR", func() (err error) { rep.PTR, err = c.LookupPTR(ctx, ip); return })
	} else {
		run("A/AAAA", func() (err error) { rep.Addrs, err = c.LookupIP(ctx, query); return })
		run("CNAME", func() error {
			cname, err := c.LookupCNAME(ctx, query)
			// Если псевдонима нет, резолвер возвращает само имя — такой CNAME не показываем.
			if err == nil && !strings.EqualFold(strings.TrimSuffix(cname, "."), strings.TrimSuffix(query, ".")) {
				rep.CNAME = cname
			}
			return err
		})
		run("MX", func() (err error) { rep.MX, err = c.LookupMX(ctx, query); return })
		run("NS", func() (err error) { rep.NS, err = c.LookupNS(ctx, query); return })
		run("TXT", func() (err error) { rep.TXT, err = c.LookupTXT(ctx, query); return })
	}
	wg.Wait()

	slices.SortFunc(rep.Addrs, netip.Addr.Compare)
	slices.SortFunc(rep.MX, func(a, b domain.MXRecord) int { return cmp.Compare(a.Pref, b.Pref) })
	slices.Sort(rep.NS)
	rep.Elapsed = time.Since(start)
	return rep
}
