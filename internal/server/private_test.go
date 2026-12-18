package server

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sylr/op-broker/internal/policy"
)

func TestPrivateEndpoints(t *testing.T) {
	const ref = "op://Demo/A/token"
	compile := func(grant bool) *policy.Policy {
		var rules []policy.Rule
		if grant {
			rules = []policy.Rule{{Principals: []string{"node:nAlice"}, Accounts: []string{"work"}, Read: []string{ref}, Items: []string{"op://Demo/A"}}}
		}
		pol, err := policy.CompilePrivate(rules, []string{"work", "other"}, "work", []string{"nAlice", "nBob"})
		if err != nil {
			t.Fatal(err)
		}
		return pol
	}
	peers := fakeWhoIs{byAddr: map[string]policy.Identity{
		"alice":   {StableID: "nAlice"},
		"bob":     {StableID: "nBob"},
		"shared":  {StableID: "nShared"},
		"tagged":  {StableID: "nAlice", Tags: []string{"tag:alice"}},
		"expired": {StableID: "nAlice", Expired: true},
		"missing": {},
	}}
	runner := &fakeRunner{values: map[string]string{ref: sentinel}, items: map[string]string{"Demo/A": `{"id":"a"}`}}
	srv := New(Config{
		WhoIs: peers, Policy: compile(true), Runner: runner,
		Accounts:       map[string]string{"work": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "other": "ZYXWVUTSRQPONMLKJIHGFEDCBA"},
		DefaultAccount: "work", Hosts: []string{"op-broker"},
		RequestTimeout: time.Second, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	request := func(peer, path, body string, secure bool, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "http://op-broker"+path, strings.NewReader(body))
		r.RemoteAddr = peer
		if secure {
			r.TLS = &tls.ConnectionState{}
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Tailscale-User-Login", "alice")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != want || want != 200 && strings.Contains(w.Body.String(), sentinel) {
			t.Errorf("%s %s TLS=%v got %d want %d", peer, path, secure, w.Code, want)
		}
	}
	const field = `{"refs":["op://Demo/A/token"]}`
	const item = `{"vault":"Demo","item":"A"}`
	const secrets = `{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","reveal":true}`
	for path, body := range map[string]string{"resolve": field, "item": item, "environments/list": "{}", "environments/secrets": secrets} {
		for _, peer := range []string{"shared", "tagged", "missing", "expired"} {
			request(peer, "/private/v1/"+path, body, true, 403)
		}
		request("alice", "/v1/"+path, body, true, 404)
		request("alice", "/private/v1/"+path, body, false, 403)
	}
	request("bob", "/private/v1/resolve", field, true, 403)
	request("bob", "/private/v1/item", item, true, 403)
	request("bob", "/private/v1/environments/list", "{}", true, 200)
	request("bob", "/private/v1/environments/secrets", secrets, true, 403)
	request("alice", "/private/v1/resolve", `{"account":"other","refs":["op://Demo/A/token"]}`, true, 403)
	request("alice", "/private/v1/resolve", `{"refs":["op://Demo/A/token","op://Demo/B/token"]}`, true, 403)
	if len(runner.calls) != 0 {
		t.Fatal("denied calls reached op")
	}
	request("alice", "/private/v1/resolve", field, true, 200)
	request("alice", "/private/v1/item", item, true, 200)
	// A reload must never combine the enrollment list of one snapshot
	// with the rules of another, even on a reused connection.
	first := compile(false)
	second, err := policy.CompilePrivate(nil, []string{"work", "other"}, "work", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetPolicy(first)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			srv.SetPolicy(second)
			srv.SetPolicy(first)
		}
	}()
	for range 20 {
		request("alice", "/private/v1/resolve", field, true, 403)
	}
	<-done
	request("alice", "/private/v1/resolve", field, true, 403)
	if len(runner.calls) != 2 {
		t.Fatal(runner.calls)
	}
}
