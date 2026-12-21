// Package domain — ядро приложения (слой «сущностей» в чистой архитектуре).
//
// Здесь описаны:
//   - сущности предметной области: множества IP-адресов, результаты
//     сканирования, ICMP-ответы, хопы трассировки, маршруты, DNS-отчёты;
//   - интерфейсы («порты»), через которые слой use case обращается к
//     внешнему миру: Pinger, PortProber, NameResolver, DNSClient, SystemNetwork.
//
// Пакет не зависит ни от одного другого пакета проекта и не выполняет
// ввода-вывода. Благодаря этому бизнес-логику можно тестировать с
// подставными (fake) реализациями интерфейсов, без сети и без прав root.
package domain

import (
	"encoding/binary"
	"iter"
	"net/netip"
	"slices"
)

// IPRange — непрерывный диапазон IPv4-адресов [First; Last], обе границы включены.
type IPRange struct {
	First netip.Addr
	Last  netip.Addr
}

// Size возвращает количество адресов в диапазоне.
// Используется uint64, потому что диапазон 0.0.0.0–255.255.255.255
// содержит 2^32 адресов и не помещается в uint32.
func (r IPRange) Size() uint64 {
	return uint64(AddrToUint32(r.Last)) - uint64(AddrToUint32(r.First)) + 1
}

// AddrToUint32 переводит IPv4-адрес в число (порядок байт big-endian),
// чтобы с адресами можно было работать как с обычными целыми числами.
func AddrToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

// Uint32ToAddr — обратное преобразование для AddrToUint32.
func Uint32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// TargetSet — множество IPv4-адресов для сканирования.
//
// Хранится не как список строк (как было раньше: сеть /8 превращалась в
// 16 млн строк в памяти), а как отсортированный набор непересекающихся
// диапазонов. Адреса генерируются «лениво» итератором All, поэтому память
// не зависит от размера сети, а дубликаты исключаются слиянием диапазонов.
type TargetSet struct {
	ranges []IPRange
}

// NewTargetSet строит множество из произвольных (возможно пересекающихся
// и неупорядоченных) диапазонов: сортирует их и склеивает соседние и
// пересекающиеся.
func NewTargetSet(ranges []IPRange) TargetSet {
	rs := slices.Clone(ranges)
	slices.SortFunc(rs, func(a, b IPRange) int { return a.First.Compare(b.First) })

	merged := rs[:0]
	for _, r := range rs {
		if n := len(merged); n > 0 {
			last := &merged[n-1]
			// Диапазоны пересекаются или идут встык (…-10 и 11-…): склеиваем.
			if uint64(AddrToUint32(r.First)) <= uint64(AddrToUint32(last.Last))+1 {
				if r.Last.Compare(last.Last) > 0 {
					last.Last = r.Last
				}
				continue
			}
		}
		merged = append(merged, r)
	}
	return TargetSet{ranges: merged}
}

// Len возвращает число адресов во множестве.
func (t TargetSet) Len() uint64 {
	var n uint64
	for _, r := range t.ranges {
		n += r.Size()
	}
	return n
}

// Ranges возвращает копию внутренних диапазонов (отсортированы, не пересекаются).
func (t TargetSet) Ranges() []IPRange { return slices.Clone(t.ranges) }

// All возвращает итератор по всем адресам множества в порядке возрастания.
//
//	for ip := range targets.All() { ... }
func (t TargetSet) All() iter.Seq[netip.Addr] {
	return func(yield func(netip.Addr) bool) {
		for _, r := range t.ranges {
			first, last := uint64(AddrToUint32(r.First)), uint64(AddrToUint32(r.Last))
			for v := first; v <= last; v++ {
				if !yield(Uint32ToAddr(uint32(v))) {
					return
				}
			}
		}
	}
}
