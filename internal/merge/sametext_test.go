package merge

import "testing"

func TestSameText(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"núcleo", "núcleo", true},
		{"n\uFFFDcleo", "núcleo", true},
		{"núcleo", "n\uFFFDcleo", true},
		{"n\uFFFDcleo", "núcleos", false},
		{"n\uFFFDcleo", "núclea", false},
		{"nucleo", "núcleo", false},
	} {
		if got := sameText(tt.a, tt.b); got != tt.want {
			t.Errorf("sameText(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}
