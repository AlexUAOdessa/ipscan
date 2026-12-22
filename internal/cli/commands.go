package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"netprobe/internal/adapter/pinger"
	"netprobe/internal/adapter/probe"
	"netprobe/internal/adapter/resolver"
	"netprobe/internal/adapter/sysnet"
	"netprobe/internal/domain"
	"netprobe/internal/input"
	"netprobe/internal/usecase"
)

// Тайм-ауты по умолчанию.
const (
	defaultDiagTimeout = 2 * time.Second // ping, trace
	defaultDNSTimeout  = 5 * time.Second // dns
)

// sweepCmd — команда sweep: ICMP-пинг диапазона; с -r — ещё и имена (PTR).
func sweepCmd(ctx context.Context, e *env) error {
	kind := domain.ScanICMP
	if e.opts.resolve {
		kind = domain.ScanName
	}
	return scanCmd(kind)(ctx, e)
}

// scanCmd создаёт обработчик команд сканирования sweep/tcp/udp/http.
func scanCmd(kind domain.ScanKind) func(context.Context, *env) error {
	return func(ctx context.Context, e *env) error {
		res := resolver.New(e.opts.server)

		// Порты задаются ключом -p или, как раньше, через двоеточие после целей.
		targetSpec, portSpec, hasPorts := input.SplitSpec(e.args[0])
		if e.opts.ports != "" {
			if hasPorts {
				return usageError{"порты указаны дважды: и через двоеточие, и ключом -p"}
			}
			portSpec, hasPorts = e.opts.ports, true
		}
		targets, err := input.ParseTargets(ctx, targetSpec, res.LookupIPv4)
		if err != nil {
			return usageError{err.Error()}
		}

		var ports []uint16
		if hasPorts && kind.UsesPorts() {
			top := input.TopTCPPorts
			if kind == domain.ScanUDP {
				top = input.TopUDPPorts
			}
			if ports, err = input.ParsePorts(portSpec, top); err != nil {
				return usageError{err.Error()}
			}
		}
		if (kind == domain.ScanTCP || kind == domain.ScanUDP) && len(ports) == 0 {
			return usageError{fmt.Sprintf("укажите порты: netprobe %s %s -p 22,80,443 (или -p 1-1024, -p top)", kind, e.args[0])}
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
			Workers: e.opts.jobs,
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

// pingCmd — команда ping: серия пингов со статистикой.
func pingCmd(ctx context.Context, e *env) error {
	host := e.args[0]
	ip, err := resolveHost(ctx, resolver.New(e.opts.server), host)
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

// traceCmd — команда trace: трассировка маршрута.
func traceCmd(ctx context.Context, e *env) error {
	host := e.args[0]
	res := resolver.New(e.opts.server)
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
		Probes:  e.opts.queries,
		Timeout: e.opts.timeoutOr(defaultDiagTimeout),
		Size:    e.opts.size,
		Resolve: !e.opts.numeric,
	}, e.out.TraceHop)
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	e.out.TraceDone(reached)
	return err
}

// dnsCmd — команда dns <имя|IP> [@сервер].
func dnsCmd(ctx context.Context, e *env) error {
	server := e.opts.server
	query := ""
	// Сервер можно указать в стиле dig: netprobe dns example.com @1.1.1.1
	for _, a := range e.args {
		if len(a) > 1 && a[0] == '@' {
			server = a[1:]
		} else if query == "" {
			query = a
		} else {
			return usageError{"использование: netprobe dns <имя|IP> [@сервер]"}
		}
	}
	if query == "" {
		return usageError{"укажите имя или IP-адрес: netprobe dns example.com"}
	}
	rep := usecase.InspectDNS(ctx, resolver.New(server), query, e.opts.timeoutOr(defaultDNSTimeout))
	e.out.DNS(rep)
	return nil
}

// routesCmd — команда route [хост].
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
	ip, err := resolveHost(ctx, resolver.New(e.opts.server), host)
	if err != nil {
		return err
	}
	r, found := usecase.LookupRoute(routes, ip)
	e.out.Routes(routes, &domain.RouteLookup{Host: host, IP: ip, Route: r, Found: found})
	return nil
}

// arpCmd — команда arp.
func arpCmd(_ context.Context, e *env) error {
	nb, err := usecase.NetInfo{Sys: sysnet.New()}.Neighbors()
	if err != nil {
		return fmt.Errorf("ARP-таблица: %w", err)
	}
	e.out.Neighbors(nb)
	return nil
}

// ifCmd — команда ifaces.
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
		return netip.Addr{}, fmt.Errorf("не удалось разрешить имя %s: имя не найдено или у него нет IPv4-адресов", host)
	}
	return ips[0], nil
}
