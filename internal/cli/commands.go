package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"ipscan/internal/adapter/pinger"
	"ipscan/internal/adapter/probe"
	"ipscan/internal/adapter/resolver"
	"ipscan/internal/adapter/sysnet"
	"ipscan/internal/domain"
	"ipscan/internal/input"
	"ipscan/internal/usecase"
)

// Тайм-ауты по умолчанию.
const (
	defaultDiagTimeout = 2 * time.Second // -pc, -tr
	defaultDNSTimeout  = 5 * time.Second // -dns
)

// scanCmd создаёт обработчик команд сканирования -sl/-sn/-sh/-su/-sp.
func scanCmd(kind domain.ScanKind) func(context.Context, *env) error {
	return func(ctx context.Context, e *env) error {
		res := resolver.New(e.opts.dnsServer)

		targetSpec, portSpec, hasPorts := input.SplitSpec(e.args[0])
		targets, err := input.ParseTargets(ctx, targetSpec, res.LookupIPv4)
		if err != nil {
			return err
		}

		var ports []uint16
		if hasPorts {
			top := input.TopTCPPorts
			if kind == domain.ScanUDP {
				top = input.TopUDPPorts
			}
			if ports, err = input.ParsePorts(portSpec, top); err != nil {
				return err
			}
		}
		switch {
		case kind == domain.ScanUDP && len(ports) == 0:
			kind = domain.ScanICMP // -su без портов — ICMP-пинг (как в прежних версиях)
		case kind == domain.ScanTCP && len(ports) == 0:
			return errors.New("для -sp нужно указать порты, например 192.168.1.1:80,443 или :1-1024")
		}

		// Сборка зависимостей: создаём только то, что нужно этому виду
		// сканирования (например, ICMP-сокет для TCP-скана не открываем).
		sc := &usecase.Scanner{Resolver: res, TCP: probe.TCP{}, UDP: probe.UDP{}, HTTP: probe.NewHTTP()}
		if kind == domain.ScanICMP || kind == domain.ScanName {
			p, err := pinger.New(pinger.Options{})
			if err != nil {
				return err
			}
			defer p.Close()
			sc.Pinger = p
		}

		opt := usecase.ScanOptions{
			Kind:    kind,
			Targets: targets,
			Ports:   ports,
			Timeout: e.opts.timeoutOr(usecase.DefaultScanTimeout),
			Workers: e.opts.workers,
			Size:    e.opts.size,
			Verbose: e.opts.verbose,
		}
		if norm, err := opt.Normalize(); err == nil {
			stop := startProgress(e.app.Stderr, norm.TotalProbes(), &opt)
			defer stop()
		}

		report, err := sc.Run(ctx, opt)
		if err != nil {
			return err
		}
		e.out.Scan(report)
		return nil
	}
}

// pingCmd — команда -pc: серия пингов со статистикой.
func pingCmd(ctx context.Context, e *env) error {
	host := e.args[0]
	ip, err := resolveHost(ctx, resolver.New(e.opts.dnsServer), host)
	if err != nil {
		return err
	}
	p, err := pinger.New(pinger.Options{RequireTTL: e.opts.ttl > 0})
	if err != nil {
		return err
	}
	defer p.Close()

	size := e.opts.size
	if size == 0 {
		size = usecase.DefaultPingSize
	}
	e.out.PingStart(host, ip, size)
	stats := usecase.Ping(ctx, p, ip, usecase.PingOptions{
		Count:    e.opts.count,
		Interval: e.opts.interval,
		Timeout:  e.opts.timeoutOr(defaultDiagTimeout),
		Size:     size,
		TTL:      e.opts.ttl,
	}, e.out.PingReply)
	// После Ctrl+C всё равно печатаем статистику — как системный ping.
	e.out.PingDone(stats)
	return nil
}

// traceCmd — команда -tr: трассировка маршрута.
func traceCmd(ctx context.Context, e *env) error {
	host := e.args[0]
	res := resolver.New(e.opts.dnsServer)
	ip, err := resolveHost(ctx, res, host)
	if err != nil {
		return err
	}
	p, err := pinger.New(pinger.Options{RequireTTL: true})
	if err != nil {
		return err
	}
	defer p.Close()

	e.out.TraceStart(host, ip, e.opts.maxHops)
	_, reached, err := usecase.Trace(ctx, p, res, ip, usecase.TraceOptions{
		MaxHops: e.opts.maxHops,
		Probes:  e.opts.probes,
		Timeout: e.opts.timeoutOr(defaultDiagTimeout),
		Size:    e.opts.size,
		Resolve: !e.opts.noResolve,
	}, e.out.TraceHop)
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	e.out.TraceDone(reached)
	return err
}

// dnsCmd — команда -dns.
func dnsCmd(ctx context.Context, e *env) error {
	rep := usecase.InspectDNS(ctx, resolver.New(e.opts.dnsServer), e.args[0], e.opts.timeoutOr(defaultDNSTimeout))
	e.out.DNS(rep)
	return nil
}

// routesCmd — команда -rt [хост].
func routesCmd(ctx context.Context, e *env) error {
	routes, err := usecase.NetInfo{Sys: sysnet.New()}.Routes()
	if err != nil {
		return fmt.Errorf("таблица маршрутизации: %w", err)
	}
	if len(e.args) == 0 {
		e.out.Routes(routes, nil)
		return nil
	}
	host := e.args[0]
	ip, err := resolveHost(ctx, resolver.New(e.opts.dnsServer), host)
	if err != nil {
		return err
	}
	r, found := usecase.LookupRoute(routes, ip)
	e.out.Routes(routes, &domain.RouteLookup{Host: host, IP: ip, Route: r, Found: found})
	return nil
}

// arpCmd — команда -arp.
func arpCmd(_ context.Context, e *env) error {
	nb, err := usecase.NetInfo{Sys: sysnet.New()}.Neighbors()
	if err != nil {
		return fmt.Errorf("ARP-таблица: %w", err)
	}
	e.out.Neighbors(nb)
	return nil
}

// ifCmd — команда -if.
func ifCmd(_ context.Context, e *env) error {
	ifs, err := usecase.NetInfo{Sys: sysnet.New()}.Interfaces()
	if err != nil {
		return fmt.Errorf("сетевые интерфейсы: %w", err)
	}
	e.out.Interfaces(ifs)
	return nil
}

// resolveHost превращает IP-адрес или имя хоста в IPv4-адрес.
func resolveHost(ctx context.Context, r domain.NameResolver, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Is4() {
			return netip.Addr{}, fmt.Errorf("поддерживается только IPv4: %s", host)
		}
		return ip, nil
	}
	ctx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
	defer cancel()
	ips, err := r.LookupIPv4(ctx, host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("не удалось разрешить имя %s: %w", host, err)
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("у имени %s нет IPv4-адресов", host)
	}
	return ips[0], nil
}
