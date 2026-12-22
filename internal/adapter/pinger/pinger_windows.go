//go:build windows

package pinger

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"netprobe/internal/domain"
)

// Функции ICMP API из iphlpapi.dll.
// Документация: https://learn.microsoft.com/windows/win32/api/icmpapi/
var (
	modIPHlpAPI         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = modIPHlpAPI.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modIPHlpAPI.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = modIPHlpAPI.NewProc("IcmpSendEcho")

	// Счётчик высокого разрешения. Системные часы Go в Windows обновляются
	// с шагом порядка миллисекунды, и у параллельных пингов RTT получался
	// одинаковым; QueryPerformanceCounter даёт точность до долей микросекунды.
	modKernel32                   = windows.NewLazySystemDLL("kernel32.dll")
	procQueryPerformanceCounter   = modKernel32.NewProc("QueryPerformanceCounter")
	procQueryPerformanceFrequency = modKernel32.NewProc("QueryPerformanceFrequency")
)

// qpc возвращает текущее значение счётчика производительности.
func qpc() int64 {
	var v int64
	procQueryPerformanceCounter.Call(uintptr(unsafe.Pointer(&v)))
	return v
}

// qpcFreq — число тиков счётчика в секунду (постоянно, пока работает система).
var qpcFreq = func() int64 {
	var f int64
	procQueryPerformanceFrequency.Call(uintptr(unsafe.Pointer(&f)))
	return f
}()

// sinceQPC переводит разницу тиков в time.Duration.
func sinceQPC(start int64) time.Duration {
	if qpcFreq <= 0 {
		return 0
	}
	d := qpc() - start
	return time.Duration(d/qpcFreq)*time.Second + time.Duration(d%qpcFreq)*time.Second/time.Duration(qpcFreq)
}

// Коды статуса IP_* из ipexport.h.
const (
	ipSuccess                   = 0
	ipDestNetUnreachable        = 11002
	ipDestHostUnreachable       = 11003
	ipDestProtUnreachable       = 11004
	ipDestPortUnreachable       = 11005
	ipReqTimedOut               = 11010
	ipTTLExpiredTransit         = 11013
	ipTTLExpiredReassem         = 11014
	ipDestUnreachable           = 11040
	defaultWindowsTTL     uint8 = 128
)

// ipOptionInformation — структура IP_OPTION_INFORMATION (параметры IP-заголовка запроса).
type ipOptionInformation struct {
	TTL         uint8
	TOS         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

// icmpEchoReply — структура ICMP_ECHO_REPLY. Раскладка полей в памяти
// совпадает с C-структурой и на 32-, и на 64-битной Windows.
type icmpEchoReply struct {
	Address       uint32 // адрес ответившего узла (байты в сетевом порядке)
	Status        uint32 // код IP_*
	RoundTripTime uint32 // RTT в миллисекундах
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

// Pinger — реализация domain.Pinger для Windows.
// Состояния не хранит: каждый вызов открывает свой ICMP-дескриптор,
// поэтому безопасен для параллельного использования.
type Pinger struct{}

var _ domain.Pinger = (*Pinger)(nil)

// New проверяет доступность ICMP API и создаёт пингер. Права администратора не нужны.
func New(Options) (*Pinger, error) {
	if err := procIcmpSendEcho.Find(); err != nil {
		return nil, fmt.Errorf("ICMP API недоступен: %w", err)
	}
	return &Pinger{}, nil
}

// Close ничего не делает (оставлен для единого интерфейса с Linux-версией).
func (*Pinger) Close() error { return nil }

// Echo отправляет один ICMP Echo Request и ждёт ответа.
//
// IcmpSendEcho — блокирующий вызов: горутина занимает поток ОС до ответа
// или тайм-аута. Для сотен параллельных проверок это нормально — рантайм Go
// сам создаёт нужное число потоков. Отмену ctx вызов не прерывает, но
// длится не дольше тайм-аута.
func (*Pinger) Echo(ctx context.Context, req domain.EchoRequest) (domain.EchoResult, error) {
	if err := ctx.Err(); err != nil {
		return domain.EchoResult{}, err
	}
	if !req.Dst.Is4() {
		return domain.EchoResult{}, fmt.Errorf("поддерживается только IPv4: %s", req.Dst)
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ttl := defaultWindowsTTL
	if req.TTL > 0 && req.TTL <= 255 {
		ttl = uint8(req.TTL)
	}

	h, _, callErr := procIcmpCreateFile.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return domain.EchoResult{}, fmt.Errorf("IcmpCreateFile: %w", callErr)
	}
	defer procIcmpCloseHandle.Call(h)

	data := payload(req.Size)
	opts := ipOptionInformation{TTL: ttl}

	// Буфер ответа: структура ICMP_ECHO_REPLY + эхо наших данных + 8 байт
	// ICMP-заголовка ошибки + запас. Выделяем как []uint64 ради выравнивания.
	replySize := unsafe.Sizeof(icmpEchoReply{}) + uintptr(len(data)) + 8 + 256
	buf := make([]uint64, (replySize+7)/8)

	// IPAddr в WinAPI — uint32, байты которого лежат в памяти в сетевом
	// порядке. На little-endian (все платформы Windows) это LittleEndian.
	ip4 := req.Dst.As4()
	dst := binary.LittleEndian.Uint32(ip4[:])
	ms := max(uint32(timeout/time.Millisecond), 1)

	start := qpc()
	n, _, callErr := procIcmpSendEcho.Call(
		h,
		uintptr(dst),
		uintptr(unsafe.Pointer(unsafe.SliceData(data))),
		uintptr(len(data)),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&buf[0])),
		replySize,
		uintptr(ms),
	)
	rtt := sinceQPC(start) // точнее, чем RoundTripTime (там целые миллисекунды)

	reply := (*icmpEchoReply)(unsafe.Pointer(&buf[0]))
	status := reply.Status
	if n == 0 {
		// Ответов нет: причина — в коде последней ошибки.
		errno, _ := callErr.(syscall.Errno)
		status = uint32(errno)
		if status == ipSuccess {
			return domain.EchoResult{}, fmt.Errorf("IcmpSendEcho(%s): неизвестная ошибка", req.Dst)
		}
	}

	var from netip.Addr
	if reply.Address != 0 {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], reply.Address)
		from = netip.AddrFrom4(b)
	}

	switch status {
	case ipSuccess:
		return domain.EchoResult{From: from, Status: domain.EchoReply, RTT: rtt}, nil
	case ipReqTimedOut:
		return domain.EchoResult{Status: domain.EchoTimeout}, nil
	case ipTTLExpiredTransit, ipTTLExpiredReassem:
		return domain.EchoResult{From: from, Status: domain.EchoTimeExceeded, RTT: rtt}, nil
	case ipDestNetUnreachable, ipDestHostUnreachable, ipDestProtUnreachable,
		ipDestPortUnreachable, ipDestUnreachable:
		return domain.EchoResult{From: from, Status: domain.EchoUnreachable, RTT: rtt}, nil
	}
	return domain.EchoResult{}, fmt.Errorf("IcmpSendEcho(%s): код %d", req.Dst, status)
}
