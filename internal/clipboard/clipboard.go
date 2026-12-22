// Package clipboard puts text on the user's clipboard with the platform's
// own command, or through the terminal when there is none.
package clipboard

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"unicode/utf16"

	"github.com/charmbracelet/x/ansi"
)

// ErrUnavailable means there is no clipboard command and no terminal.
var ErrUnavailable = errors.New("no clipboard found (on Linux, install wl-clipboard, xclip or xsel)")

// Env is what choosing a method depends on, so tests can supply it.
type Env struct {
	GOOS     string
	Getenv   func(string) string
	LookPath func(string) (string, error)
	// Terminal is the terminal to send an OSC 52 sequence to, or nil.
	Terminal io.Writer
}

// Copy puts text on the clipboard. Over SSH the command would fill the
// remote machine's clipboard, so the terminal is asked first: OSC 52 is
// carried out by the terminal the user is sitting at. confirmed is false
// for that method, since a terminal that ignores the sequence says
// nothing.
func Copy(env Env, text string) (confirmed bool, err error) {
	remote := env.Getenv("SSH_CONNECTION") != "" || env.Getenv("SSH_TTY") != ""
	argv := command(env)
	if env.Terminal != nil && (remote || argv == nil) {
		_, err := io.WriteString(env.Terminal, ansi.SetSystemClipboard(text))
		return false, err
	}
	if argv == nil {
		return false, ErrUnavailable
	}
	cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec // argv is one of the fixed commands below
	cmd.Stdin = strings.NewReader(text)
	if env.GOOS == "windows" {
		cmd.Stdin = strings.NewReader(utf16le(text)) // clip.exe reads other bytes as the OEM code page
	}
	// pbcopy reads stdin in the locale's encoding, and a bare LANG=C would
	// garble anything but ASCII.
	cmd.Env = append(os.Environ(), "LC_CTYPE=UTF-8")
	if err := cmd.Run(); err != nil {
		return false, errors.New(argv[0] + ": " + err.Error())
	}
	return true, nil
}

func command(env Env) []string {
	var candidates [][]string
	switch env.GOOS {
	case "darwin":
		candidates = [][]string{{"pbcopy"}}
	case "windows":
		candidates = [][]string{{"clip"}}
	default:
		if env.Getenv("WAYLAND_DISPLAY") != "" {
			candidates = append(candidates, []string{"wl-copy"})
		}
		if env.Getenv("DISPLAY") != "" {
			candidates = append(candidates, []string{"xclip", "-selection", "clipboard"}, []string{"xsel", "--clipboard", "--input"})
		}
	}
	for _, c := range candidates {
		if _, err := env.LookPath(c[0]); err == nil {
			return c
		}
	}
	return nil
}

func utf16le(s string) string {
	var b []byte
	for _, u := range utf16.Encode(append([]rune{0xfeff}, []rune(s)...)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return string(b)
}
