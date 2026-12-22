package source

import (
	"reflect"
	"strings"
	"unicode"
)

// CleanText removes control characters from server text. A WHOIS or RDAP
// answer is written by a registrar, a registry, or anyone on the path of
// plaintext WHOIS, and an escape sequence left in it would run on the
// terminal that prints it. Tabs and line breaks become spaces, so text
// they separated stays separated.
func CleanText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return ' '
		case unicode.IsControl(r):
			return -1
		}
		return r
	}, s)
}

// Clean applies CleanText to every string reachable from *v through its
// exported fields, slices and pointers. It walks the type rather than
// naming fields so that a field added to a record later is covered
// without anyone remembering to. []byte is left alone: a source's Raw is
// the exact answer, by contract.
func Clean[T any](v *T) { clean(reflect.ValueOf(v).Elem()) }

func clean(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(CleanText(v.String()))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				clean(v.Field(i))
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		for i := range v.Len() {
			clean(v.Index(i))
		}
	case reflect.Pointer:
		if !v.IsNil() {
			clean(v.Elem())
		}
	}
}

// CleanAll cleans every record in recs in place and returns it.
func CleanAll[T any](recs []T) []T {
	for i := range recs {
		Clean(&recs[i])
	}
	return recs
}
