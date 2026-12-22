// Package usecase содержит бизнес-логику приложения (слой «сценариев
// использования» в чистой архитектуре): как сканировать диапазон, как
// считать статистику пинга, как выполнять трассировку.
//
// Use case работает только с интерфейсами из пакета domain. Он не знает,
// как именно отправляются пакеты (raw-сокет Linux или IcmpSendEcho в
// Windows) и куда выводится результат (текст или JSON).
package usecase

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"netprobe/internal/domain"
)

// Значения по умолчанию для сканирования.
const (
	DefaultWorkers     = 256
	DefaultScanTimeout = time.Second
	DefaultPingSize    = 32
)

// ScanOptions — параметры одного запуска сканирования.
type ScanOptions struct {
	Kind    domain.ScanKind
	Targets domain.TargetSet
	Ports   []uint16      // для TCP/UDP обязательны; для HTTP по умолчанию 80; для ICMP игнорируются
	Timeout time.Duration // тайм-аут одной проверки
	Workers int           // число одновременных проверок
	Size    int           // размер данных ICMP-пакета
	Verbose bool          // включать в отчёт отрицательные результаты (закрытые порты, молчащие хосты)

	// Progress, если не nil, увеличивается на 1 после каждой проверки.
	// Через него интерфейс может показывать индикатор прогресса.
	Progress *atomic.Uint64
}

// Scanner выполняет параллельное сканирование. Поля — зависимости,
// которые внедряет точка сборки приложения (internal/cli). Заполнять нужно
// только те, что требуются выбранному виду сканирования.
type Scanner struct {
	Pinger   domain.Pinger       // для ICMP и Name
	Resolver domain.NameResolver // для Name
	TCP      domain.PortProber   // для TCP
	UDP      domain.PortProber   // для UDP
	HTTP     domain.PortProber   // для HTTP
}

// probeFunc проверяет одну пару «адрес + порт».
type probeFunc func(ctx context.Context, ip netip.Addr, port uint16) domain.HostResult

// Normalize заполняет значения по умолчанию и проверяет параметры.
// Вызывается из Run, но доступна и снаружи — например, чтобы заранее
// узнать число проверок для индикатора прогресса.
func (o ScanOptions) Normalize() (ScanOptions, error) {
	if o.Timeout <= 0 {
		o.Timeout = DefaultScanTimeout
	}
	if o.Workers <= 0 {
		o.Workers = DefaultWorkers
	}
	if o.Size <= 0 {
		o.Size = DefaultPingSize
	}
	switch o.Kind {
	case domain.ScanICMP, domain.ScanName:
		o.Ports = nil
	case domain.ScanHTTP:
		if len(o.Ports) == 0 {
			o.Ports = []uint16{80}
		}
	case domain.ScanTCP, domain.ScanUDP:
		if len(o.Ports) == 0 {
			return o, errors.New("не указаны порты (например -p 80,443 или -p 1-1024)")
		}
	default:
		return o, fmt.Errorf("неизвестный вид сканирования: %q", o.Kind)
	}
	return o, nil
}

// TotalProbes — сколько проверок выполнит сканирование (адреса × порты).
func (o ScanOptions) TotalProbes() uint64 {
	n := o.Targets.Len()
	if len(o.Ports) > 0 {
		n *= uint64(len(o.Ports))
	}
	return n
}

// Run выполняет сканирование и возвращает отчёт с отсортированными результатами.
//
// Схема работы — классический пул воркеров:
//
//	producer ──jobs──▶ [worker × N] ──▶ results (под мьютексом)
//
// Задания (адрес, порт) генерируются лениво, поэтому даже огромные
// диапазоны не занимают память. Параллелизм идёт по парам «адрес+порт», а
// не только по адресам: проверка 1000 портов одного хоста тоже
// распараллеливается (раньше порты одного хоста проверялись по очереди).
//
// При отмене ctx (Ctrl+C) новые задания перестают выдаваться, уже собранные
// результаты возвращаются с флагом Interrupted.
func (s *Scanner) Run(ctx context.Context, opt ScanOptions) (domain.ScanReport, error) {
	opt, err := opt.Normalize()
	if err != nil {
		return domain.ScanReport{}, err
	}
	probe, err := s.prober(opt)
	if err != nil {
		return domain.ScanReport{}, err
	}

	total := opt.TotalProbes()
	workers := opt.Workers
	if uint64(workers) > total {
		workers = int(total)
	}

	type job struct {
		ip   netip.Addr
		port uint16
	}
	var (
		start   = time.Now()
		jobs    = make(chan job, workers)
		mu      sync.Mutex
		results []domain.HostResult
		done    atomic.Uint64
		wg      sync.WaitGroup
	)

	for range workers {
		wg.Go(func() {
			for j := range jobs {
				r := probe(ctx, j.ip, j.port)
				if ctx.Err() != nil {
					// Проверка прервана отменой — её результат недостоверен.
					continue
				}
				done.Add(1)
				if opt.Progress != nil {
					opt.Progress.Add(1)
				}
				if keep(r, opt) {
					mu.Lock()
					results = append(results, r)
					mu.Unlock()
				}
			}
		})
	}

	ports := opt.Ports
	if len(ports) == 0 {
		ports = []uint16{0} // одна проверка на адрес
	}
produce:
	for ip := range opt.Targets.All() {
		for _, port := range ports {
			select {
			case jobs <- job{ip, port}:
			case <-ctx.Done():
				break produce
			}
		}
	}
	close(jobs)
	wg.Wait()

	if opt.Kind == domain.ScanUDP && !opt.Verbose {
		results = filterUDP(results)
	}
	slices.SortFunc(results, domain.CompareHostResults)

	return domain.ScanReport{
		Kind:        opt.Kind,
		Ports:       opt.Ports,
		Targets:     opt.Targets.Len(),
		Probes:      done.Load(),
		Elapsed:     time.Since(start),
		Interrupted: ctx.Err() != nil,
		Results:     results,
	}, nil
}

// prober выбирает функцию проверки под вид сканирования и проверяет,
// что нужные зависимости внедрены.
func (s *Scanner) prober(opt ScanOptions) (probeFunc, error) {
	missing := func(name string) error {
		return fmt.Errorf("сканер не настроен: не задан %s для %s", name, opt.Kind)
	}

	switch opt.Kind {
	case domain.ScanICMP:
		if s.Pinger == nil {
			return nil, missing("Pinger")
		}
		return func(ctx context.Context, ip netip.Addr, _ uint16) domain.HostResult {
			return s.echo(ctx, ip, opt)
		}, nil

	case domain.ScanName:
		if s.Pinger == nil || s.Resolver == nil {
			return nil, missing("Pinger/Resolver")
		}
		// DNS часто отвечает медленнее хостов в локальной сети, поэтому
		// на обратный запрос даём не меньше 2 секунд.
		dnsTimeout := max(opt.Timeout, 2*time.Second)
		return func(ctx context.Context, ip netip.Addr, _ uint16) domain.HostResult {
			// PTR-запрос и пинг выполняются одновременно.
			nameCh := make(chan string, 1)
			go func() {
				rctx, cancel := context.WithTimeout(ctx, dnsTimeout)
				defer cancel()
				name, _ := s.Resolver.Reverse(rctx, ip)
				nameCh <- name
			}()
			r := s.echo(ctx, ip, opt)
			r.Name = <-nameCh
			return r
		}, nil

	case domain.ScanHTTP:
		if s.HTTP == nil {
			return nil, missing("HTTP-проверка")
		}
		return portProbe(s.HTTP, opt.Timeout), nil
	case domain.ScanTCP:
		if s.TCP == nil {
			return nil, missing("TCP-проверка")
		}
		return portProbe(s.TCP, opt.Timeout), nil
	case domain.ScanUDP:
		if s.UDP == nil {
			return nil, missing("UDP-проверка")
		}
		return portProbe(s.UDP, opt.Timeout), nil
	}
	return nil, fmt.Errorf("неизвестный вид сканирования: %q", opt.Kind)
}

// echo выполняет один ICMP-пинг и переводит ответ в строку отчёта.
func (s *Scanner) echo(ctx context.Context, ip netip.Addr, opt ScanOptions) domain.HostResult {
	res, err := s.Pinger.Echo(ctx, domain.EchoRequest{Dst: ip, Size: opt.Size, Timeout: opt.Timeout})
	r := domain.HostResult{IP: ip, State: domain.StateDown}
	switch {
	case err != nil:
		r.Info = err.Error()
	case res.Status == domain.EchoReply:
		r.State, r.RTT = domain.StateUp, res.RTT
	case res.Status == domain.EchoUnreachable:
		r.Info = "узел недоступен"
		if res.From.IsValid() && res.From != ip {
			r.Info += " (ответ от " + res.From.String() + ")"
		}
	case res.Status == domain.EchoTimeExceeded:
		r.Info = "истёк TTL"
	}
	return r
}

// portProbe адаптирует PortProber к probeFunc.
func portProbe(p domain.PortProber, timeout time.Duration) probeFunc {
	return func(ctx context.Context, ip netip.Addr, port uint16) domain.HostResult {
		pr := p.Probe(ctx, ip, port, timeout)
		return domain.HostResult{IP: ip, Port: port, State: pr.State, RTT: pr.RTT, Info: pr.Info}
	}
}

// keep решает, попадёт ли результат в отчёт.
func keep(r domain.HostResult, opt ScanOptions) bool {
	switch {
	case opt.Verbose, r.State.Positive():
		return true
	case opt.Kind == domain.ScanName:
		return r.Name != "" // хост не пингуется, но имеет имя в DNS — тоже полезно
	case opt.Kind == domain.ScanUDP:
		// Временно сохраняем, окончательно решает filterUDP.
		return r.State == domain.StateOpenFiltered || r.State == domain.StateClosed
	}
	return false
}

// filterUDP убирает «шум» UDP-сканирования.
//
// У UDP нет рукопожатия: если ответа нет, порт может быть открыт (сервис
// молчит), закрыт файрволом — или хоста просто не существует. Поэтому
// результат «открыт|фильтр» оставляем только для «живых» хостов — тех,
// что ответили хоть на одном порту данными или ICMP Port Unreachable.
// Сами закрытые порты в обычном режиме не показываются.
func filterUDP(results []domain.HostResult) []domain.HostResult {
	alive := make(map[netip.Addr]bool)
	for _, r := range results {
		if r.State == domain.StateOpen || r.State == domain.StateClosed {
			alive[r.IP] = true
		}
	}
	return slices.DeleteFunc(results, func(r domain.HostResult) bool {
		return r.State == domain.StateClosed || (r.State == domain.StateOpenFiltered && !alive[r.IP])
	})
}
