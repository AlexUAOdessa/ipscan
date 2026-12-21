//go:build !windows

package probe

import (
	"errors"
	"syscall"
)

// isRefused — удалённый хост отверг TCP-подключение (пришёл RST).
func isRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

// isPortUnreachable — на UDP-датаграмму пришёл ICMP Port Unreachable.
// Linux сообщает об этом ошибкой ECONNREFUSED на «подключённом» UDP-сокете.
func isPortUnreachable(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
