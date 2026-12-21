//go:build windows

package probe

import (
	"errors"

	"golang.org/x/sys/windows"
)

// В Windows сетевые ошибки — это коды Winsock (WSA*), и errors.Is с
// syscall.ECONNREFUSED на них не срабатывает. Поэтому проверки отдельные
// для каждой ОС.

// isRefused — удалённый хост отверг TCP-подключение (пришёл RST).
func isRefused(err error) bool {
	return errors.Is(err, windows.WSAECONNREFUSED)
}

// isPortUnreachable — на UDP-датаграмму пришёл ICMP Port Unreachable.
// Winsock сообщает об этом ошибкой WSAECONNRESET при следующем чтении.
func isPortUnreachable(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, windows.WSAECONNREFUSED)
}
