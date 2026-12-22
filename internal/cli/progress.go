package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"netprobe/internal/usecase"
)

// startProgress показывает индикатор прогресса сканирования в stderr и
// возвращает функцию остановки. Индикатор включается, только если stderr —
// терминал (при перенаправлении в файл или в отладчике он не нужен) и
// проверок достаточно много, чтобы ожидание было заметным.
//
// Прогресс пишется в stderr, поэтому не мешает перенаправлять результаты
// (stdout) в файл: netprobe sweep 10.0.0.0/16 > hosts.txt
func startProgress(w io.Writer, total uint64, opt *usecase.ScanOptions) (stop func()) {
	if total < 512 || !isTerminal(w) {
		return func() {}
	}
	counter := new(atomic.Uint64)
	opt.Progress = counter

	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				fmt.Fprint(w, "\r"+strings.Repeat(" ", 60)+"\r") // стираем строку
				return
			case <-tick.C:
				n := counter.Load()
				fmt.Fprintf(w, "\rСканирование: %5.1f%%  (%d из %d)", float64(n)*100/float64(total), n, total)
			}
		}
	}()
	return func() {
		close(done)
		<-finished
	}
}

// isTerminal: w — консоль (а не файл или канал).
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
