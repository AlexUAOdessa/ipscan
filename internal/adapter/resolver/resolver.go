// Package resolver — адаптер DNS поверх стандартного net.Resolver.
// Реализует domain.NameResolver (для сканера и трассировки) и
// domain.DNSClient (для команды -dns).
package resolver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"ipscan/internal/domain"
)

// Resolver выполняет DNS-запросы через системный резолвер или через
// указанный DNS-сервер.
type Resolver struct {
	r      *net.Resolver
	server string
}

var (
	_ domain.NameResolver = (*Resolver)(nil)
	_ domain.DNSClient    = (*Resolver)(nil)
)

// New создаёт резолвер. server — адрес DNS-сервера ("8.8.8.8" или
// "8.8.8.8:53"); пустая строка — использовать системные настройки.
func New(server string) *Resolver {
	if server == "" {
		return &Resolver{r: net.DefaultResolver}
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	return &Resolver{
		server: server,
		r: &net.Resolver{
			// Встроенный в Go резолвер позволяет подменить адрес сервера
			// через Dial (системный резолвер такого не умеет).
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, server)
			},
		},
	}
}

// Server возвращает адрес DNS-сервера или "" для системного.
func (r *Resolver) Server() string { return r.server }

// LookupIPv4 возвращает IPv4-адреса имени.
func (r *Resolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.lookupNetIP(ctx, "ip4", host)
}

// LookupIP возвращает все адреса имени (A и AAAA).
func (r *Resolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.lookupNetIP(ctx, "ip", host)
}

func (r *Resolver) lookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	ips, err := r.r.LookupNetIP(ctx, network, host)
	if err != nil {
		return nil, notFoundIsEmpty(err)
	}
	for i := range ips {
		ips[i] = ips[i].Unmap() // ::ffff:1.2.3.4 → 1.2.3.4
	}
	return ips, nil
}

// Reverse возвращает первое имя из PTR-записи или "".
func (r *Resolver) Reverse(ctx context.Context, ip netip.Addr) (string, error) {
	names, err := r.LookupPTR(ctx, ip)
	if err != nil || len(names) == 0 {
		return "", err
	}
	return names[0], nil
}

// LookupPTR возвращает имена из PTR-записей (без завершающей точки).
func (r *Resolver) LookupPTR(ctx context.Context, ip netip.Addr) ([]string, error) {
	names, err := r.r.LookupAddr(ctx, ip.String())
	if err != nil {
		return nil, notFoundIsEmpty(err)
	}
	for i := range names {
		names[i] = strings.TrimSuffix(names[i], ".")
	}
	return names, nil
}

// LookupCNAME возвращает каноническое имя.
func (r *Resolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	cname, err := r.r.LookupCNAME(ctx, host)
	if err != nil {
		return "", notFoundIsEmpty(err)
	}
	return strings.TrimSuffix(cname, "."), nil
}

// LookupMX возвращает почтовые серверы домена.
func (r *Resolver) LookupMX(ctx context.Context, host string) ([]domain.MXRecord, error) {
	mx, err := r.r.LookupMX(ctx, host)
	if err != nil {
		return nil, notFoundIsEmpty(err)
	}
	out := make([]domain.MXRecord, 0, len(mx))
	for _, m := range mx {
		out = append(out, domain.MXRecord{Host: strings.TrimSuffix(m.Host, "."), Pref: m.Pref})
	}
	return out, nil
}

// LookupNS возвращает DNS-серверы, обслуживающие домен.
func (r *Resolver) LookupNS(ctx context.Context, host string) ([]string, error) {
	ns, err := r.r.LookupNS(ctx, host)
	if err != nil {
		return nil, notFoundIsEmpty(err)
	}
	out := make([]string, 0, len(ns))
	for _, n := range ns {
		out = append(out, strings.TrimSuffix(n.Host, "."))
	}
	return out, nil
}

// LookupTXT возвращает TXT-записи (SPF, верификации доменов и т. п.).
func (r *Resolver) LookupTXT(ctx context.Context, host string) ([]string, error) {
	txt, err := r.r.LookupTXT(ctx, host)
	if err != nil {
		return nil, notFoundIsEmpty(err)
	}
	return txt, nil
}

// notFoundIsEmpty превращает «запись не найдена» в отсутствие ошибки:
// для отчёта это не сбой, а просто пустой результат.
func notFoundIsEmpty(err error) error {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil
	}
	return err
}
