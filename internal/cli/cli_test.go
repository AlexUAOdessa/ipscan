package cli

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseOptionsForms(t *testing.T) {
	// Короткие и длинные формы, "=", ключи до и после аргумента.
	o, pos, err := parseOptions([]string{"-p", "22,80", "10.0.0.0/24", "--timeout=500ms", "-j", "64", "--json", "-r"})
	if err != nil {
		t.Fatal(err)
	}
	if o.ports != "22,80" || o.timeout != 500*time.Millisecond || o.jobs != 64 || !o.json || !o.resolve {
		t.Errorf("разобрано неверно: %+v", o)
	}
	if !slices.Equal(pos, []string{"10.0.0.0/24"}) {
		t.Errorf("позиционные: %v", pos)
	}

	o, _, err = parseOptions([]string{"--ports", "top", "-t", "300", "--max-hops=10", "-n"})
	if err != nil || o.ports != "top" || o.timeout != 300*time.Millisecond || o.maxHops != 10 || !o.numeric {
		t.Errorf("err=%v opts=%+v", err, o)
	}

	// "--" завершает ключи.
	_, pos, _ = parseOptions([]string{"-v", "--", "a", "-b"})
	if !slices.Equal(pos, []string{"a", "-b"}) {
		t.Errorf("после --: %v", pos)
	}

	for _, bad := range [][]string{{"--nope"}, {"-t", "abc"}, {"-q", "50"}, {"-j", "-1"}} {
		if _, _, err := parseOptions(bad); err == nil {
			t.Errorf("parseOptions(%v): ожидалась ошибка", bad)
		}
	}
}

func run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	app := &App{Version: "test", Stdout: &out, Stderr: &errOut}
	code := app.Run(context.Background(), args)
	return code, out.String(), errOut.String()
}

func TestRunHelpAndErrors(t *testing.T) {
	if code, out, _ := run("help"); code != 0 || !strings.Contains(out, "netprobe test") || !strings.Contains(out, "sweep") {
		t.Errorf("help: code=%d", code)
	}
	if code, out, _ := run("tcp", "--help"); code != 0 || !strings.Contains(out, "netprobe tcp") {
		t.Errorf("tcp --help: code=%d out=%q", code, out)
	}
	if code, out, _ := run("help", "-sp"); code != 0 || !strings.Contains(out, "netprobe tcp") {
		t.Errorf("псевдоним -sp должен вести на tcp: code=%d", code)
	}
	if code, _, _ := run("nope"); code != 2 {
		t.Errorf("неизвестная команда: code=%d", code)
	}
	if code, _, errOut := run("tcp", "10.0.0.1"); code != 2 || !strings.Contains(errOut, "-p") {
		t.Errorf("tcp без портов: code=%d err=%q", code, errOut)
	}
	if code, _, _ := run("tcp", "10.0.0.1:22", "-p", "80"); code != 2 {
		t.Errorf("порты дважды: code=%d", code)
	}
	if code, _, _ := run("route", "a", "b"); code != 2 {
		t.Errorf("лишний аргумент: code=%d", code)
	}
	if code, out, _ := run("version"); code != 0 || strings.TrimSpace(out) != "netprobe test" {
		t.Errorf("version: %q", out)
	}
}
