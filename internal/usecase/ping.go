package usecase

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"time"

	"netprobe/internal/domain"
)

// PingOptions — параметры команды ping.
type PingOptions struct {
	Count    int           // число запросов; 0 или меньше — бесконечно, до отмены ctx
	Interval time.Duration // пауза между запросами
	Timeout  time.Duration // ожидание одного ответа
	Size     int           // размер данных
	TTL      int           // TTL пакетов; 0 — по умолчанию ОС
}

// Ping отправляет серию ICMP-запросов к dst, вызывая onReply после
// каждого (для потокового вывода), и возвращает итоговую статистику.
// Отмена ctx (Ctrl+C) завершает серию досрочно — статистика всё равно
// считается по уже отправленным пакетам, как в системном ping.
func Ping(ctx context.Context, p domain.Pinger, dst netip.Addr, opt PingOptions, onReply func(domain.PingReply)) domain.PingStats {
	if opt.Interval <= 0 {
		opt.Interval = time.Second
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 2 * time.Second
	}
	if opt.Size <= 0 {
		opt.Size = DefaultPingSize
	}

	stats := domain.PingStats{Target: dst}
	var rtts []time.Duration

	for seq := 1; opt.Count <= 0 || seq <= opt.Count; seq++ {
		if ctx.Err() != nil {
			break
		}
		sentAt := time.Now()
		res, err := p.Echo(ctx, domain.EchoRequest{Dst: dst, TTL: opt.TTL, Size: opt.Size, Timeout: opt.Timeout})
		if errors.Is(err, context.Canceled) {
			break // прервано пользователем — этот пакет не учитываем
		}
		stats.Sent++
		if err == nil && res.Status == domain.EchoReply {
			stats.Received++
			rtts = append(rtts, res.RTT)
		}
		if onReply != nil {
			onReply(domain.PingReply{Seq: seq, Result: res, Err: err})
		}

		if opt.Count > 0 && seq == opt.Count {
			break // после последнего запроса не ждём
		}
		// Выдерживаем интервал от момента отправки, а не от получения ответа.
		wait := time.NewTimer(opt.Interval - time.Since(sentAt))
		select {
		case <-ctx.Done():
		case <-wait.C:
		}
		wait.Stop()
	}

	stats.Min, stats.Avg, stats.Max, stats.StdDev = summarize(rtts)
	return stats
}

// summarize считает минимум, среднее, максимум и стандартное отклонение.
func summarize(rtts []time.Duration) (minV, avg, maxV, stddev time.Duration) {
	if len(rtts) == 0 {
		return 0, 0, 0, 0
	}
	minV, maxV = rtts[0], rtts[0]
	var sum, sumSq float64
	for _, d := range rtts {
		minV, maxV = min(minV, d), max(maxV, d)
		f := float64(d)
		sum += f
		sumSq += f * f
	}
	n := float64(len(rtts))
	mean := sum / n
	variance := max(sumSq/n-mean*mean, 0) // max защищает от -0.0000001 из-за погрешности float
	return minV, time.Duration(mean), maxV, time.Duration(math.Sqrt(variance))
}
