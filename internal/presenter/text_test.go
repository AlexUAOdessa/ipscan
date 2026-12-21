package presenter

import "testing"

func TestFormatPorts(t *testing.T) {
	tests := map[string][]uint16{
		"":                  nil,
		"80":                {80},
		"22,80-82,443":      {22, 80, 81, 82, 443},
		"1-3,5,65534-65535": {1, 2, 3, 5, 65534, 65535},
	}
	for want, in := range tests {
		if got := FormatPorts(in); got != want {
			t.Errorf("FormatPorts(%v) = %q, ожидали %q", in, got, want)
		}
	}
}
