package usecase

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"netprobe/internal/domain"
)

// TraceOptions — параметры команды trace.
type TraceOptions struct {
	MaxHops int           // максимальный TTL (по умолчанию 30)
	Probes  int           // запросов на каждый прыжок (по умолчанию 3)
	Timeout time.Duration // ожидание одного ответа
	Size    int           // размер данных
	Resolve bool          // определять имена узлов (PTR)
}

// Trace выполняет трассировку маршрута до dst.
//
// Принцип (как у tracert/traceroute): отправляем ICMP Echo с TTL = 1, 2, 3…
// Каждый маршрутизатор уменьшает TTL на 1 и, когда тот становится 0,
// отбрасывает пакет и присылает ICMP Time Exceeded со своим адресом. Так
// по очереди узнаём все узлы пути. Когда отвечает сам адресат (Echo
// Reply), трассировка завершена.
//
// onHop вызывается после каждого прыжка — для потокового вывода.
// Возвращает пройденные прыжки и признак достижения адресата.
func Trace(ctx context.Context, p domain.Pinger, r domain.NameResolver, dst netip.Addr,
	opt TraceOptions, onHop func(domain.TraceHop)) ([]domain.TraceHop, bool, error) {

	if opt.MaxHops <= 0 {
		opt.MaxHops = 30
	}
	if opt.Probes <= 0 {
		opt.Probes = 3
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 2 * time.Second
	}
	if opt.Size <= 0 {
		opt.Size = DefaultPingSize
	}

	var hops []domain.TraceHop
	for ttl := 1; ttl <= opt.MaxHops; ttl++ {
		hop := domain.TraceHop{TTL: ttl}

		// Запросы одного прыжка отправляются последовательно: маршрутизаторы
		// часто ограничивают частоту ICMP-ответов, и параллельная пачка
		// давала бы ложные «*».
		for i := range opt.Probes {
			res, err := p.Echo(ctx, domain.EchoRequest{Dst: dst, TTL: ttl, Size: opt.Size, Timeout: opt.Timeout})
			if ctx.Err() != nil {
				return hops, false, ctx.Err()
			}
			if err != nil {
				// Ошибка на самом первом запросе почти всегда означает,
				// что трассировка невозможна в принципе (нет прав и т. п.).
				if ttl == 1 && i == 0 {
					return nil, false, fmt.Errorf("трассировка невозможна: %w", err)
				}
				res = domain.EchoResult{Status: domain.EchoTimeout}
			}
			hop.Probes = append(hop.Probes, res)

			if res.From.IsValid() && !slices.ContainsFunc(hop.Hosts, func(h domain.HopHost) bool { return h.Addr == res.From }) {
				hop.Hosts = append(hop.Hosts, domain.HopHost{Addr: res.From})
			}
			switch res.Status {
			case domain.EchoReply:
				hop.Reached = true
			case domain.EchoUnreachable:
				hop.Unreachable = true
			}
		}

		if opt.Resolve && r != nil {
			for i := range hop.Hosts {
				rctx, cancel := context.WithTimeout(ctx, opt.Timeout)
				hop.Hosts[i].Name, _ = r.Reverse(rctx, hop.Hosts[i].Addr)
				cancel()
			}
		}

		hops = append(hops, hop)
		if onHop != nil {
			onHop(hop)
		}
		if hop.Reached || hop.Unreachable {
			return hops, hop.Reached, nil
		}
	}
	return hops, false, nil
}
