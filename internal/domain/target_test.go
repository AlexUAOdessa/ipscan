package domain

import (
	"net/netip"
	"testing"
)

func r(a, b string) IPRange {
	return IPRange{First: netip.MustParseAddr(a), Last: netip.MustParseAddr(b)}
}

func TestTargetSetMerge(t *testing.T) {
	set := NewTargetSet([]IPRange{
		r("10.0.0.10", "10.0.0.20"),
		r("10.0.0.1", "10.0.0.5"),
		r("10.0.0.6", "10.0.0.9"),   // встык с предыдущим — склеивается
		r("10.0.0.15", "10.0.0.30"), // пересекается
		r("10.0.1.0", "10.0.1.0"),
	})
	got := set.Ranges()
	if len(got) != 2 || got[0] != r("10.0.0.1", "10.0.0.30") || got[1] != r("10.0.1.0", "10.0.1.0") {
		t.Errorf("получили %v", got)
	}
	if set.Len() != 31 {
		t.Errorf("Len = %d", set.Len())
	}
}

func TestTargetSetFullRange(t *testing.T) {
	// Граничный случай: весь диапазон IPv4 не должен переполнять счётчики.
	set := NewTargetSet([]IPRange{r("0.0.0.0", "255.255.255.255"), r("255.255.255.255", "255.255.255.255")})
	if set.Len() != 1<<32 {
		t.Errorf("Len = %d", set.Len())
	}
	n := 0
	for range set.All() {
		if n++; n == 3 {
			break // итератор должен корректно останавливаться
		}
	}
}
