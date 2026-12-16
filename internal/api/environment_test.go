package api

import (
	"strings"
	"testing"
)

func TestParseEnvironmentSecrets(t *testing.T) {
	const record = `{"name":"KEY","value":"demo","concealed":true}`
	for _, body := range []string{
		"", "null", "[null]", "{}", "[", "[" + record + "][]",
		"[" + record + "," + record + "]",
		`[{"name":"KEY","concealed":false}]`,
		`[{"name":"KEY","value":null,"concealed":false}]`,
		`[{"name":"KEY","value":""}]`,
		`[{"name":"KEY","value":"","concealed":null}]`,
		`[{"name":"KEY","value":"","concealed":"true"}]`,
		`[{"name":"KEY","value":"","value":"demo","concealed":true}]`,
		`[{"name":"KEY","value":"","\u0076alue":"demo","concealed":true}]`,
		`[{"name":"KEY","value":"\u0000","concealed":true}]`,
		`[{"name":"KEY","value":"\ud800","concealed":true}]`,
		`[{"name":"KEY","value":"` + "\xff" + `","concealed":true}]`,
		`[{"name":"1=KEY","value":"demo","concealed":true}]`,
		`[{"name":"KEY","value":"demo","concealed":true,"error":"partial"}]`,
	} {
		if got, err := ParseEnvironmentSecrets([]byte(body)); err == nil || got != nil || strings.Contains(err.Error(), "demo") {
			t.Errorf("did not safely reject %q", body)
		}
	}
	if got, err := ParseEnvironmentSecrets([]byte("[]")); err != nil || got == nil || len(got) != 0 {
		t.Fatal("empty array rejected")
	}
}

func TestParseEnvironments(t *testing.T) {
	const entry = `{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"demo"}`
	for _, body := range []string{
		"null", "[null]", "[" + entry + "," + entry + "]", "[" + entry + "] extra",
		`[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","name":null}]`,
		`[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"demo\u0000"}]`,
		`[{"id":"bad","name":"demo"}]`,
	} {
		if got, err := ParseEnvironments([]byte(body)); err == nil || got != nil {
			t.Errorf("accepted %q", body)
		}
	}
}
