// Package sysnet — адаптер, реализующий domain.SystemNetwork: сетевые
// интерфейсы, таблица маршрутизации и ARP-таблица.
//
// Интерфейсы получаются кроссплатформенно (пакет net). Маршруты и ARP
// зависят от ОС:
//   - Windows: функции GetIpForwardTable / GetIpNetTable из iphlpapi.dll
//     (то же, что показывают «route print» и «arp -a»);
//   - Linux: файлы /proc/net/route и /proc/net/arp;
//   - прочие ОС: «не поддерживается».
package sysnet

import (
	"net"
	"net/netip"

	"netprobe/internal/domain"
)

// System — реализация domain.SystemNetwork для текущей ОС.
type System struct{}

var _ domain.SystemNetwork = System{}

// New создаёт адаптер.
func New() System { return System{} }

// Interfaces возвращает сетевые интерфейсы с адресами.
func (System) Interfaces() ([]domain.NetInterface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]domain.NetInterface, 0, len(ifs))
	for _, ifc := range ifs {
		ni := domain.NetInterface{
			Index: ifc.Index,
			Name:  ifc.Name,
			MAC:   ifc.HardwareAddr,
			MTU:   ifc.MTU,
			Up:    ifc.Flags&net.FlagUp != 0,
			Flags: flagNames(ifc.Flags),
		}
		ni.Addrs = interfacePrefixes(&ifc)
		out = append(out, ni)
	}
	return out, nil
}

// interfacePrefixes возвращает адреса интерфейса вместе с длиной префикса.
func interfacePrefixes(ifc *net.Interface) []netip.Prefix {
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok {
			continue
		}
		ones, _ := ipnet.Mask.Size()
		out = append(out, netip.PrefixFrom(ip.Unmap(), ones))
	}
	return out
}

func flagNames(f net.Flags) []string {
	var out []string
	for _, x := range []struct {
		flag net.Flags
		name string
	}{
		{net.FlagUp, "up"},
		{net.FlagRunning, "running"},
		{net.FlagLoopback, "loopback"},
		{net.FlagBroadcast, "broadcast"},
		{net.FlagMulticast, "multicast"},
		{net.FlagPointToPoint, "pointtopoint"},
	} {
		if f&x.flag != 0 {
			out = append(out, x.name)
		}
	}
	return out
}

// ifaceInfo — краткие сведения об интерфейсе для подписей в маршрутах и ARP.
type ifaceInfo struct {
	name string
	ipv4 netip.Addr // первый IPv4-адрес интерфейса
}

// interfaceIndex строит справочник «индекс интерфейса → имя и IPv4».
func interfaceIndex() map[int]ifaceInfo {
	m := map[int]ifaceInfo{}
	ifs, err := net.Interfaces()
	if err != nil {
		return m
	}
	for _, ifc := range ifs {
		info := ifaceInfo{name: ifc.Name}
		for _, p := range interfacePrefixes(&ifc) {
			if p.Addr().Is4() {
				info.ipv4 = p.Addr()
				break
			}
		}
		m[ifc.Index] = info
	}
	return m
}

// interfaceByName — то же, но с ключом-именем (в Linux маршруты ссылаются на имя устройства).
func interfaceByName() map[string]ifaceInfo {
	m := map[string]ifaceInfo{}
	for _, info := range interfaceIndex() {
		m[info.name] = info
	}
	return m
}
