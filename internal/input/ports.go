package input

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// TopTCPPorts — популярные TCP-порты (подставляются вместо слова "top").
var TopTCPPorts = []uint16{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587,
	993, 995, 1433, 1521, 1723, 2049, 3306, 3389, 5432, 5900, 5985, 6379,
	8080, 8443, 9100, 9200,
}

// TopUDPPorts — популярные UDP-порты (подставляются вместо слова "top").
var TopUDPPorts = []uint16{
	53, 67, 69, 123, 137, 138, 161, 162, 500, 514, 520, 1194, 1812, 1813, 1900, 4500, 5353,
}

// ParsePorts разбирает список портов: "80", "80,443", "1-1024", "22,80-90",
// "top" (заменяется на список top). Результат отсортирован и без повторов.
func ParsePorts(spec string, top []uint16) ([]uint16, error) {
	if spec == "" {
		return nil, errors.New("после двоеточия не указаны порты")
	}
	var ports []uint16
	for item := range strings.SplitSeq(spec, ",") {
		switch {
		case item == "":
			continue
		case strings.EqualFold(item, "top"):
			ports = append(ports, top...)
		case strings.Contains(item, "-"):
			l, r, _ := strings.Cut(item, "-")
			from, err := parsePort(l)
			if err != nil {
				return nil, err
			}
			to, err := parsePort(r)
			if err != nil {
				return nil, err
			}
			if from > to {
				return nil, fmt.Errorf("начальный порт (%d) больше конечного (%d)", from, to)
			}
			for p := uint32(from); p <= uint32(to); p++ {
				ports = append(ports, uint16(p))
			}
		default:
			p, err := parsePort(item)
			if err != nil {
				return nil, err
			}
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return nil, errors.New("не указаны порты")
	}
	slices.Sort(ports)
	return slices.Compact(ports), nil
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("недопустимый порт: %q (допустимо 1–65535)", s)
	}
	return uint16(n), nil
}
