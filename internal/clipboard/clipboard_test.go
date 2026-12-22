package clipboard

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func env(goos string, vars map[string]string, installed ...string) Env {
	return Env{
		GOOS:   goos,
		Getenv: func(k string) string { return vars[k] },
		LookPath: func(n string) (string, error) {
			if slices.Contains(installed, n) {
				return n, nil
			}
			return "", exec.ErrNotFound
		},
	}
}

func TestCommand(t *testing.T) {
	x11 := map[string]string{"DISPLAY": ":0"}
	wayland := map[string]string{"DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0"}
	tests := []struct {
		name string
		env  Env
		want string
	}{
		{"mac", env("darwin", nil, "pbcopy"), "pbcopy"},
		{"windows", env("windows", nil, "clip"), "clip"},
		{"wayland", env("linux", wayland, "wl-copy", "xclip"), "wl-copy"},
		{"wayland without wl-copy", env("linux", wayland, "xclip"), "xclip"},
		{"x11", env("linux", x11, "wl-copy", "xsel"), "xsel"},
		{"no display", env("linux", nil, "xclip"), ""},
		{"nothing installed", env("linux", x11), ""},
	}
	for _, tt := range tests {
		got := ""
		if argv := command(tt.env); argv != nil {
			got = argv[0]
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestCopy_UsesTheTerminalOverSSHAndWithoutACommand(t *testing.T) {
	for name, e := range map[string]Env{
		"ssh":        env("darwin", map[string]string{"SSH_CONNECTION": "x"}, "pbcopy"),
		"no command": env("linux", nil),
	} {
		var tty bytes.Buffer
		e.Terminal = &tty
		confirmed, err := Copy(e, "hello")
		if err != nil || confirmed {
			t.Errorf("%s: confirmed = %v, err = %v; want an unconfirmed success", name, confirmed, err)
		}
		if tty.String() != ansi.SetSystemClipboard("hello") {
			t.Errorf("%s: terminal got %q", name, tty.String())
		}
	}
	if _, err := Copy(env("linux", nil), "hello"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no command, no terminal: err = %v, want ErrUnavailable", err)
	}
}

// TestCopy_RunsTheCommand puts a stand-in pbcopy on PATH, so the test
// never touches the real clipboard.
func TestCopy_RunsTheCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	script := "#!/bin/sh\n/bin/cat > '" + out + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "pbcopy"), []byte(script), 0o755); err != nil { //nolint:gosec // must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	confirmed, err := Copy(env("darwin", nil, "pbcopy"), "bücher")
	if err != nil || !confirmed {
		t.Fatalf("confirmed = %v, err = %v", confirmed, err)
	}
	if got, _ := os.ReadFile(out); string(got) != "bücher" { //nolint:gosec // test path
		t.Errorf("copied %q", got)
	}
}

func TestUTF16LE(t *testing.T) {
	if got, want := utf16le("aé"), "\xff\xfea\x00\xe9\x00"; got != want {
		t.Errorf("utf16le = %q, want %q", got, want)
	}
}
