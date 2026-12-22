//go:build windows

package sysnet

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"netprobe/internal/domain"
)

// Функции IP Helper API.
// https://learn.microsoft.com/windows/win32/api/iphlpapi/
var (
	modIPHlpAPI           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable = modIPHlpAPI.NewProc("GetIpForwardTable")
	procGetIpNetTable     = modIPHlpAPI.NewProc("GetIpNetTable")
)

const (
	errInsufficientBuffer = 122 // ERROR_INSUFFICIENT_BUFFER: нужен буфер побольше
	errNoData             = 232 // ERROR_NO_DATA: таблица пуста

	forwardRowSize = 14 * 4 // MIB_IPFORWARDROW: 14 полей DWORD
	netRowSize     = 24     // MIB_IPNETROW: DWORD, DWORD, BYTE[8], DWORD, DWORD

	routeTypeDirect = 3 // MIB_IPROUTE_TYPE_DIRECT: сеть подключена напрямую
)

// fetchTable вызывает функцию вида F(table, *size, order) и возвращает
// сырые байты таблицы. Первый вызов с нулевым буфером узнаёт нужный
// размер; цикл нужен на случай, если таблица выросла между вызовами.
func fetchTable(proc *windows.LazyProc) ([]byte, error) {
	var size uint32
	for range 5 {
		var buf []uint32 // []uint32 — ради выравнивания полей DWORD
		var ptr unsafe.Pointer
		if size > 0 {
			buf = make([]uint32, (size+3)/4)
			ptr = unsafe.Pointer(&buf[0])
		}
		r, _, _ := proc.Call(uintptr(ptr), uintptr(unsafe.Pointer(&size)), 1 /* отсортировать */)
		switch r {
		case 0:
			if buf == nil {
				return nil, nil
			}
			return unsafe.Slice((*byte)(ptr), len(buf)*4), nil
		case errInsufficientBuffer:
			continue
		case errNoData:
			return nil, nil
		default:
			return nil, fmt.Errorf("%s: %w", proc.Name, syscall.Errno(r))
		}
	}
	return nil, fmt.Errorf("%s: таблица постоянно меняется, повторите попытку", proc.Name)
}

// Routes читает таблицу маршрутизации IPv4 (MIB_IPFORWARDTABLE).
func (System) Routes() ([]domain.Route, error) {
	raw, err := fetchTable(procGetIpForwardTable)
	if err != nil || len(raw) < 4 {
		return nil, err
	}
	ifaces := interfaceIndex()
	n := int(binary.LittleEndian.Uint32(raw)) // dwNumEntries
	routes := make([]domain.Route, 0, n)
	for i := range n {
		off := 4 + i*forwardRowSize
		if off+forwardRowSize > len(raw) {
			break
		}
		row := raw[off : off+forwardRowSize]
		dword := func(k int) uint32 { return binary.LittleEndian.Uint32(row[k*4:]) }
		// Адреса в структуре хранятся в сетевом порядке байт — берём байты как есть.
		addr := func(k int) netip.Addr { return netip.AddrFrom4([4]byte(row[k*4 : k*4+4])) }

		ones, _ := net.IPMask(row[4:8]).Size() // dwForwardMask
		r := domain.Route{
			Destination: netip.PrefixFrom(addr(0), ones), // dwForwardDest
			Metric:      int(dword(9)),                   // dwForwardMetric1
		}
		if next := addr(3); dword(5) != routeTypeDirect && !next.IsUnspecified() { // dwForwardNextHop, dwForwardType
			r.Gateway = next
		}
		ifIndex := int(dword(4)) // dwForwardIfIndex
		if info, ok := ifaces[ifIndex]; ok {
			r.Interface, r.IfAddr = info.name, info.ipv4
		} else {
			r.Interface = fmt.Sprintf("#%d", ifIndex)
		}
		routes = append(routes, r)
	}
	return routes, nil
}

// Neighbors читает ARP-таблицу (MIB_IPNETTABLE).
func (System) Neighbors() ([]domain.Neighbor, error) {
	raw, err := fetchTable(procGetIpNetTable)
	if err != nil || len(raw) < 4 {
		return nil, err
	}
	ifaces := interfaceIndex()
	n := int(binary.LittleEndian.Uint32(raw))
	out := make([]domain.Neighbor, 0, n)
	for i := range n {
		off := 4 + i*netRowSize
		if off+netRowSize > len(raw) {
			break
		}
		row := raw[off : off+netRowSize]
		ifIndex := int(binary.LittleEndian.Uint32(row[0:]))
		macLen := min(int(binary.LittleEndian.Uint32(row[4:])), 8)
		typ := binary.LittleEndian.Uint32(row[20:])

		var state string
		switch typ {
		case 2: // MIB_IPNET_TYPE_INVALID — запись недействительна
			continue
		case 3:
			state = "dynamic"
		case 4:
			state = "static"
		default:
			state = "other"
		}
		nb := domain.Neighbor{
			IP:    netip.AddrFrom4([4]byte(row[16:20])),
			MAC:   net.HardwareAddr(append([]byte(nil), row[8:8+macLen]...)),
			State: state,
		}
		if macLen == 0 {
			nb.State = "incomplete"
		}
		if info, ok := ifaces[ifIndex]; ok {
			nb.Interface = info.name
		} else {
			nb.Interface = fmt.Sprintf("#%d", ifIndex)
		}
		out = append(out, nb)
	}
	return out, nil
}
