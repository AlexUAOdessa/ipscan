package input

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// collect превращает множество целей в список строк для сравнения.
func collect(t *testing.T, spec string, resolve ResolveFunc) []string {
	t.Helper()
	set, err := ParseTargets(context.Background(), spec, resolve)
	if err != nil {
		t.Fatalf("ParseTargets(%q): %v", spec, err)
	}
	var out []string
	for ip := range set.All() {
		out = append(out, ip.String())
	}
	return out
}

func TestParseTargets(t *testing.T) {
	tests := []struct {
		spec string
		want []string
	}{
		{"10.0.0.7", []string{"10.0.0.7"}},
		{"10.0.0.1,3,5", []string{"10.0.0.1", "10.0.0.3", "10.0.0.5"}},
		{"10.0.0.1-3", []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}},
		{"10.0.0.254-10.0.1.1", []string{"10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"}},
		{"10.0.0.0/30", []string{"10.0.0.1", "10.0.0.2"}},                // без сети и broadcast
		{"10.0.0.8/31", []string{"10.0.0.8", "10.0.0.9"}},                // /31 — оба адреса
		{"10.0.0.5/32", []string{"10.0.0.5"}},                            // один адрес
		{"10.0.0.3,1,2,3", []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}}, // повторы и сортировка
		{"10.0.0.1, 2", []string{"10.0.0.1", "10.0.0.2"}},                // пробелы допускаются
		{"10.0.0.1,5-6", []string{"10.0.0.1", "10.0.0.5", "10.0.0.6"}},   // диапазон октетов
	}
	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			spec, _, _ := SplitSpec(tt.spec)
			if got := collect(t, spec, nil); !slices.Equal(got, tt.want) {
				t.Errorf("получили %v, ожидали %v", got, tt.want)
			}
		})
	}
}

func TestParseTargetsHostname(t *testing.T) {
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "gw.local" {
			return []netip.Addr{netip.MustParseAddr("192.168.1.1")}, nil
		}
		return nil, errors.New("not found")
	}
	got := collect(t, "gw.local,192.168.1.2", resolve)
	if want := []string{"192.168.1.1", "192.168.1.2"}; !slices.Equal(got, want) {
		t.Errorf("получили %v, ожидали %v", got, want)
	}
	if _, err := ParseTargets(context.Background(), "unknown.local", resolve); err == nil {
		t.Error("ожидалась ошибка для неразрешимого имени")
	}
}

func TestParseTargetsErrors(t *testing.T) {
	for _, spec := range []string{"", "5", "10.0.0.300", "10.0.0.5-1", "10.0.0.0/33", "::1/64", "10.0.0.1-x9"} {
		if _, err := ParseTargets(context.Background(), spec, nil); err == nil {
			t.Errorf("ParseTargets(%q): ожидалась ошибка", spec)
		}
	}
}

func TestLargeNetworkIsLazy(t *testing.T) {
	// /8 — 16 млн адресов. Множество хранит один диапазон, а не список.
	set, err := ParseTargets(context.Background(), "10.0.0.0/8", nil)
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 1<<24-2 || len(set.Ranges()) != 1 {
		t.Errorf("Len=%d, диапазонов=%d", set.Len(), len(set.Ranges()))
	}
}

func TestSplitSpec(t *testing.T) {
	tg, ps, ok := SplitSpec("10.0.0.1-5:22, 80")
	if tg != "10.0.0.1-5" || ps != "22,80" || !ok {
		t.Errorf("получили %q %q %v", tg, ps, ok)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("443,80-82,22,80", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{22, 80, 81, 82, 443}; !slices.Equal(got, want) {
		t.Errorf("получили %v, ожидали %v", got, want)
	}

	got, _ = ParsePorts("top,1", []uint16{80, 22})
	if want := []uint16{1, 22, 80}; !slices.Equal(got, want) {
		t.Errorf("top: получили %v, ожидали %v", got, want)
	}

	all, _ := ParsePorts("1-65535", nil)
	if len(all) != 65535 || all[len(all)-1] != 65535 {
		t.Errorf("1-65535: %d портов", len(all))
	}

	for _, bad := range []string{"", "0", "65536", "90-80", "abc", "1-"} {
		if _, err := ParsePorts(bad, nil); err == nil {
			t.Errorf("ParsePorts(%q): ожидалась ошибка", bad)
		}
	}
}
