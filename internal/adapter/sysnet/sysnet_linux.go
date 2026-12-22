//go:build linux

package sysnet

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"netprobe/internal/domain"
)

const (
	rtfGateway = 0x0002 // RTF_GATEWAY: маршрут через шлюз

	atfCom  = 0x02 // ATF_COM: MAC-адрес известен
	atfPerm = 0x04 // ATF_PERM: статическая запись
)

// Routes читает /proc/net/route:
//
//	Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
//	eth0  00000000    0101A8C0 0003 0      0   100    00000000 0 0 0
//
// Адреса записаны в hex в порядке байт процессора.
func (System) Routes() ([]domain.Route, error) {
	rows, err := readTable("/proc/net/route")
	if err != nil {
		return nil, err
	}
	ifaces := interfaceByName()
	routes := make([]domain.Route, 0, len(rows))
	for _, f := range rows {
		if len(f) < 8 {
			continue
		}
		dst, err1 := hexAddr(f[1])
		gw, err2 := hexAddr(f[2])
		flags, err3 := strconv.ParseUint(f[3], 16, 32)
		metric, err4 := strconv.Atoi(f[6])
		mask, err5 := hexAddr(f[7])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
			continue
		}
		m := mask.As4()
		ones, _ := net.IPMask(m[:]).Size()
		r := domain.Route{
			Destination: netip.PrefixFrom(dst, ones),
			Interface:   f[0],
			IfAddr:      ifaces[f[0]].ipv4,
			Metric:      metric,
		}
		if flags&rtfGateway != 0 {
			r.Gateway = gw
		}
		routes = append(routes, r)
	}
	return routes, nil
}

// Neighbors читает /proc/net/arp:
//
//	IP address   HW type  Flags  HW address         Mask  Device
//	192.168.1.1  0x1      0x2    aa:bb:cc:dd:ee:ff  *     eth0
func (System) Neighbors() ([]domain.Neighbor, error) {
	rows, err := readTable("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	out := make([]domain.Neighbor, 0, len(rows))
	for _, f := range rows {
		if len(f) < 6 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		flags, _ := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		mac, _ := net.ParseMAC(f[3])
		state := "incomplete"
		switch {
		case flags&atfPerm != 0:
			state = "static"
		case flags&atfCom != 0:
			state = "dynamic"
		}
		out = append(out, domain.Neighbor{IP: ip, MAC: mac, Interface: f[5], State: state})
	}
	return out, nil
}

// readTable читает табличный файл /proc, пропуская строку заголовка.
func readTable(path string) ([][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("чтение %s: %w", path, err)
	}
	defer f.Close()
	var rows [][]string
	sc := bufio.NewScanner(f)
	for first := true; sc.Scan(); first = false {
		if !first {
			rows = append(rows, strings.Fields(sc.Text()))
		}
	}
	return rows, sc.Err()
}

// hexAddr разбирает адрес из /proc/net/route ("0101A8C0" → 192.168.1.1 на x86).
func hexAddr(s string) (netip.Addr, error) {
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return netip.Addr{}, err
	}
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], uint32(v))
	return netip.AddrFrom4(b), nil
}
