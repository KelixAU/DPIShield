package ui

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Shuushi0/AutoDPI/internal/config"
)

// Every field the page edits is written to the file. A field the merge forgets
// answers "saved" and changes nothing, which is how the HTTP/3 switch spent a
// check build doing nothing: the page showed it on and the service never saw it.
func TestEverySettingsFieldIsSaved(t *testing.T) {
	in := Settings{
		Engines:     []string{"tlsrec"},
		SpoofSNI:    "www.example.com",
		DNSTakeover: true,
		BlockQUIC:   false, // the default is true: false is the telling value
		DoHHTTP3:    true,
		Escalate:    !config.Default().EscalateOnSilence,
		Local:       []string{"corp.example"},
		RetestHours: 7,
		HedgeMS:     321,
		Language:    "en",
		UpdateHours: 11,
		Direct:      []string{"bank.example"},
		DoH:         []string{"1.1.1.1"},
		ECH:         true,
		ECHResolver: "abcd1234test",
	}
	b, err := MergeConfig(filepath.Join(t.TempDir(), "config.json"), in)
	if err != nil {
		t.Fatalf("MergeConfig: %v", err)
	}
	got, err := config.Parse(b)
	if err != nil {
		t.Fatalf("the file it wrote does not parse: %v", err)
	}
	sv, cv := reflect.ValueOf(in), reflect.ValueOf(got)
	for i := 0; i < sv.NumField(); i++ {
		f := sv.Type().Field(i)
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		want := sv.Field(i).Interface()
		switch tag {
		case "engines":
			want = config.TunnelLast(in.Engines)
		case "local_domains":
			want = in.Local // normalized in place by the merge
		case "direct_domains":
			want = in.Direct
		}
		have, ok := fieldWithTag(cv, tag)
		if !ok {
			t.Fatalf("%s (%s): config has no field with that tag", f.Name, tag)
		}
		if !reflect.DeepEqual(have, want) {
			t.Errorf("%s (%s): the file says %v, the page said %v", f.Name, tag, have, want)
		}
	}
}

// fieldWithTag is the value of the field of v whose json tag is tag.
func fieldWithTag(v reflect.Value, tag string) (any, bool) {
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		if strings.Split(t.Field(i).Tag.Get("json"), ",")[0] == tag {
			return v.Field(i).Interface(), true
		}
	}
	return nil, false
}
