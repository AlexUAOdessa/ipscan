//go:build !windows

package pinger

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"netprobe/internal/domain"
)

const (
	protocolICMP = 1  // номер протокола ICMP в IP-заголовке
	defaultTTL   = 64 // TTL по умолчанию в Linux
)

// Pinger — реализация domain.Pinger для Linux и других unix-систем.
//
// Устройство:
//   - один ICMP-сокет на весь процесс;
//   - фоновая горутина readLoop читает все входящие ICMP-сообщения;
//   - каждый вызов Echo получает уникальный seq, регистрирует «ожидающего»
//     (waiter) в карте waiters и ждёт ответа на своём канале;
//   - readLoop по seq находит ожидающего и передаёт ему ответ.
//
// Так сотни параллельных пингов обслуживаются одним сокетом.
type Pinger struct {
	conn       *icmp.PacketConn
	pc         *ipv4.PacketConn // нужен для установки TTL
	privileged bool             // raw-сокет (true) или ping-сокет (false)
	id         int              // ICMP Identifier — отличает наши пакеты от чужих на raw-сокете
	seq        atomic.Uint32

	sendMu sync.Mutex // TTL — свойство сокета, поэтому «установить TTL + отправить» делаем атомарно

	mu      sync.Mutex
	waiters map[uint16]*waiter

	closeOnce sync.Once
	closed    chan struct{}
}

var _ domain.Pinger = (*Pinger)(nil)

type waiter struct {
	dst netip.Addr
	ch  chan reply
}

type reply struct {
	from   netip.Addr
	status domain.EchoStatus
	at     time.Time
}

// New открывает ICMP-сокет. Порядок попыток:
//  1. raw-сокет "ip4:icmp" — нужен root или CAP_NET_RAW, умеет всё, включая трассировку;
//  2. ping-сокет "udp4" — без прав, если разрешён sysctl net.ipv4.ping_group_range;
//     годится для пинга и сканирования, но не для трассировки.
func New(opts Options) (*Pinger, error) {
	conn, rawErr := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	privileged := rawErr == nil
	if !privileged {
		if opts.RequireTTL {
			return nil, fmt.Errorf("для трассировки нужен raw ICMP-сокет (%v).\n"+
				"Запустите от root или выдайте право: sudo setcap cap_net_raw+ep <путь к netprobe>", rawErr)
		}
		var err error
		conn, err = icmp.ListenPacket("udp4", "0.0.0.0")
		if err != nil {
			return nil, fmt.Errorf("не удалось открыть ICMP-сокет:\n  raw: %v\n  ping-сокет: %v\n"+
				"Запустите от root, выдайте право (sudo setcap cap_net_raw+ep <путь к netprobe>)\n"+
				"или разрешите ping-сокеты: sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"", rawErr, err)
		}
	}

	p := &Pinger{
		conn:       conn,
		pc:         conn.IPv4PacketConn(),
		privileged: privileged,
		id:         os.Getpid() & 0xffff,
		waiters:    make(map[uint16]*waiter),
		closed:     make(chan struct{}),
	}
	go p.readLoop()
	return p, nil
}

// Close закрывает сокет и останавливает фоновое чтение.
func (p *Pinger) Close() error {
	var err error
	p.closeOnce.Do(func() {
		close(p.closed)
		err = p.conn.Close()
	})
	return err
}

// Echo отправляет один ICMP Echo Request и ждёт ответа. Безопасен для
// параллельного вызова.
func (p *Pinger) Echo(ctx context.Context, req domain.EchoRequest) (domain.EchoResult, error) {
	if !req.Dst.Is4() {
		return domain.EchoResult{}, fmt.Errorf("поддерживается только IPv4: %s", req.Dst)
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ttl := req.TTL
	if ttl <= 0 || ttl > 255 {
		ttl = defaultTTL
	}

	// Регистрируемся как ожидающий ответа с этим seq.
	seq := uint16(p.seq.Add(1))
	w := &waiter{dst: req.Dst, ch: make(chan reply, 1)}
	p.mu.Lock()
	p.waiters[seq] = w
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiters, seq)
		p.mu.Unlock()
	}()

	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: p.id, Seq: int(seq), Data: payload(req.Size)},
	}
	b, err := msg.Marshal(nil) // контрольная сумма считается здесь
	if err != nil {
		return domain.EchoResult{}, err
	}

	var dst net.Addr = &net.IPAddr{IP: req.Dst.AsSlice()}
	if !p.privileged {
		dst = &net.UDPAddr{IP: req.Dst.AsSlice()}
	}

	start, err := p.send(b, dst, ttl)
	if err != nil {
		return domain.EchoResult{}, fmt.Errorf("отправка ICMP на %s: %w", req.Dst, err)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-w.ch:
		return domain.EchoResult{From: r.from, Status: r.status, RTT: r.at.Sub(start)}, nil
	case <-timer.C:
		return domain.EchoResult{Status: domain.EchoTimeout}, nil
	case <-ctx.Done():
		return domain.EchoResult{}, ctx.Err()
	}
}

// send устанавливает TTL и отправляет пакет. Возвращает момент отправки.
// При ENOBUFS (переполнен буфер отправки — бывает при массовом
// сканировании) делает несколько повторов с короткой паузой.
func (p *Pinger) send(b []byte, dst net.Addr, ttl int) (time.Time, error) {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if err := p.pc.SetTTL(ttl); err != nil {
		return time.Time{}, err
	}
	var err error
	for range 10 {
		start := time.Now()
		if _, err = p.conn.WriteTo(b, dst); err == nil {
			return start, nil
		}
		if !errors.Is(err, syscall.ENOBUFS) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	return time.Time{}, err
}

// readLoop читает все входящие ICMP-сообщения до закрытия сокета.
func (p *Pinger) readLoop() {
	buf := make([]byte, 1500)
	for {
		n, peer, err := p.conn.ReadFrom(buf)
		at := time.Now()
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p.dispatch(buf[:n], peer, at)
	}
}

// dispatch разбирает ICMP-сообщение и передаёт его ожидающей горутине.
//
// Учитываются три типа сообщений:
//   - Echo Reply — ответ адресата;
//   - Time Exceeded — маршрутизатор отбросил пакет из-за TTL (трассировка);
//   - Destination Unreachable — адрес/сеть недоступны.
//
// В двух последних наш исходный пакет вложен в тело ошибки, и seq берётся оттуда.
func (p *Pinger) dispatch(b []byte, peer net.Addr, at time.Time) {
	msg, err := icmp.ParseMessage(protocolICMP, b)
	if err != nil {
		return
	}
	var (
		id, seq int
		ok      bool
		status  domain.EchoStatus
	)
	switch body := msg.Body.(type) {
	case *icmp.Echo:
		if msg.Type != ipv4.ICMPTypeEchoReply {
			return // например, наш же Echo Request при пинге 127.0.0.1
		}
		id, seq, ok, status = body.ID, body.Seq, true, domain.EchoReply
	case *icmp.TimeExceeded:
		id, seq, ok = innerEcho(body.Data)
		status = domain.EchoTimeExceeded
	case *icmp.DstUnreach:
		id, seq, ok = innerEcho(body.Data)
		status = domain.EchoUnreachable
	}
	if !ok {
		return
	}
	// На raw-сокет приходят ICMP-ответы для всех программ в системе —
	// отбрасываем чужие по Identifier. Ping-сокет ядро фильтрует само
	// (и подменяет ID), поэтому там проверка не нужна.
	if p.privileged && id != p.id {
		return
	}

	from := addrOf(peer)
	p.mu.Lock()
	w := p.waiters[uint16(seq)]
	p.mu.Unlock()
	if w == nil {
		return // ответ пришёл после тайм-аута
	}
	if status == domain.EchoReply && from != w.dst {
		return // Echo Reply должен прийти именно от адресата
	}
	select {
	case w.ch <- reply{from: from, status: status, at: at}:
	default: // уже получен другой ответ на этот seq
	}
}

// innerEcho извлекает ID и seq нашего Echo Request из тела ICMP-ошибки.
// Тело содержит исходный IP-заголовок и первые 8 байт исходного ICMP.
func innerEcho(data []byte) (id, seq int, ok bool) {
	if len(data) < 20 {
		return 0, 0, false
	}
	ihl := int(data[0]&0x0f) * 4 // длина IP-заголовка в байтах
	if data[9] != protocolICMP || len(data) < ihl+8 {
		return 0, 0, false
	}
	inner := data[ihl:]
	if inner[0] != byte(ipv4.ICMPTypeEcho) {
		return 0, 0, false
	}
	return int(binary.BigEndian.Uint16(inner[4:])), int(binary.BigEndian.Uint16(inner[6:])), true
}

// addrOf достаёт IP из адреса отправителя (IPAddr для raw, UDPAddr для ping-сокета).
func addrOf(a net.Addr) netip.Addr {
	var ip net.IP
	switch v := a.(type) {
	case *net.IPAddr:
		ip = v.IP
	case *net.UDPAddr:
		ip = v.IP
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}
