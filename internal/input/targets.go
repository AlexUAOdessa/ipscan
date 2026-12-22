// Package input разбирает текстовые спецификации целей и портов из
// командной строки и превращает их в доменные объекты.
//
// Это слой «интерфейса пользователя»: он знает о синтаксисе
// «192.168.0.1-100:22,80», но ничего не знает о том, как выполняется
// сканирование.
package input

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"netprobe/internal/domain"
)

// ResolveFunc разрешает имя хоста в IPv4-адреса. Передаётся снаружи, чтобы
// пакет не зависел от конкретной реализации DNS (и легко тестировался).
type ResolveFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// SplitSpec отделяет порты от целей и убирает пробелы:
//
//	"10.0.0.1-50:22,80" → ("10.0.0.1-50", "22,80", true)
//	"10.0.0.0/24"       → ("10.0.0.0/24", "", false)
func SplitSpec(spec string) (targets, ports string, hasPorts bool) {
	spec = strings.Join(strings.Fields(spec), "")
	return strings.Cut(spec, ":")
}

// ParseTargets разбирает список целей, разделённых запятыми. Каждый элемент:
//
//	192.168.0.10                 — один адрес
//	5                            — последний октет; первые три берутся из предыдущего адреса
//	192.168.0.1-100              — диапазон последнего октета
//	192.168.0.0-192.168.3.255    — произвольный диапазон
//	10-20                        — диапазон октетов относительно предыдущего адреса
//	192.168.0.0/24               — сеть CIDR (без адреса сети и broadcast для префиксов < /31)
//	example.com                  — имя хоста (все его IPv4-адреса)
//
// Повторы и пересечения устраняются автоматически.
func ParseTargets(ctx context.Context, spec string, resolve ResolveFunc) (domain.TargetSet, error) {
	if spec == "" {
		return domain.TargetSet{}, errors.New("не указаны адреса для проверки")
	}

	var (
		ranges []domain.IPRange
		base   netip.Addr // последний полностью указанный адрес — «база» для сокращённой записи
	)
	add := func(first, last netip.Addr) {
		ranges = append(ranges, domain.IPRange{First: first, Last: last})
		base = last
	}

	for item := range strings.SplitSeq(spec, ",") {
		switch {
		case item == "":
			continue

		case strings.Contains(item, "/"):
			r, err := parseCIDR(item)
			if err != nil {
				return domain.TargetSet{}, err
			}
			add(r.First, r.Last)

		case hasLetter(item):
			if resolve == nil {
				return domain.TargetSet{}, fmt.Errorf("имена хостов не поддерживаются: %s", item)
			}
			ips, err := resolve(ctx, item)
			if err != nil {
				return domain.TargetSet{}, fmt.Errorf("не удалось разрешить имя %s: %w", item, err)
			}
			if len(ips) == 0 {
				return domain.TargetSet{}, fmt.Errorf("не удалось разрешить имя %s: имя не найдено или у него нет IPv4-адресов", item)
			}
			for _, ip := range ips {
				add(ip, ip)
			}

		case strings.Contains(item, "-"):
			left, right, _ := strings.Cut(item, "-")
			first, err := parseAddrOrOctet(left, base)
			if err != nil {
				return domain.TargetSet{}, err
			}
			// Правая граница может быть октетом — тогда он подставляется в начальный адрес.
			last, err := parseAddrOrOctet(right, first)
			if err != nil {
				return domain.TargetSet{}, err
			}
			if last.Less(first) {
				return domain.TargetSet{}, fmt.Errorf("начало диапазона больше конца: %s", item)
			}
			add(first, last)

		default:
			ip, err := parseAddrOrOctet(item, base)
			if err != nil {
				return domain.TargetSet{}, err
			}
			add(ip, ip)
		}
	}

	if len(ranges) == 0 {
		return domain.TargetSet{}, errors.New("не указаны адреса для проверки")
	}
	return domain.NewTargetSet(ranges), nil
}

// parseCIDR превращает сеть вида 192.168.1.0/24 в диапазон адресов хостов.
func parseCIDR(s string) (domain.IPRange, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() {
		return domain.IPRange{}, fmt.Errorf("неверная запись сети CIDR: %s", s)
	}
	p = p.Masked() // 192.168.1.77/24 → 192.168.1.0/24
	first := uint64(domain.AddrToUint32(p.Addr()))
	last := first + (uint64(1) << (32 - p.Bits())) - 1
	// В сетях /0–/30 первый адрес — адрес сети, последний — broadcast;
	// хостов на них нет, проверять их бессмысленно.
	if p.Bits() < 31 {
		first++
		last--
	}
	return domain.IPRange{First: domain.Uint32ToAddr(uint32(first)), Last: domain.Uint32ToAddr(uint32(last))}, nil
}

// parseAddrOrOctet разбирает полный IPv4-адрес или одиночный октет.
// Октет подставляется последним байтом в base.
func parseAddrOrOctet(s string, base netip.Addr) (netip.Addr, error) {
	if strings.Contains(s, ".") {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() {
			return netip.Addr{}, fmt.Errorf("недопустимый IPv4-адрес: %s", s)
		}
		return ip, nil
	}
	octet, err := strconv.Atoi(s)
	if err != nil || octet < 0 || octet > 255 {
		return netip.Addr{}, fmt.Errorf("недопустимый октет: %q", s)
	}
	if !base.IsValid() {
		return netip.Addr{}, fmt.Errorf("октет %s указан без предшествующего полного адреса", s)
	}
	b := base.As4()
	b[3] = byte(octet)
	return netip.AddrFrom4(b), nil
}

// hasLetter отличает имя хоста от адреса или диапазона: в адресах букв нет.
func hasLetter(s string) bool {
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return true
		}
	}
	return false
}
