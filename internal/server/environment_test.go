package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/sylr/op-broker/internal/api"
	"github.com/sylr/op-broker/internal/policy"
)

func TestEnvironmentRequests(t *testing.T) {
	h := newHarness(t)
	const list = "/v1/environments/list"
	const secrets = "/v1/environments/secrets"
	const id = `"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa"`
	for _, tt := range []struct {
		path, body string
		want       api.Code
	}{
		{list, `{"reveal":true}`, api.CodeBadRequest},
		{list, `{}{}`, api.CodeBadRequest},
		{secrets, `{` + id + `}`, api.CodeBadRequest},
		{secrets, `{` + id + `,"reveal":false}`, api.CodeBadRequest},
		{secrets, `{` + id + `,"reveal":null}`, api.CodeBadRequest},
		{secrets, `{` + id + `,"reveal":true,"args":[]}`, api.CodeBadRequest},
		{secrets, `{"id":"--help","reveal":true}`, api.CodeBadRequest},
		{secrets, `{` + id + `,"reveal":true}`, api.CodeDenied},
	} {
		rec := h.do(t, http.MethodPost, tt.path, tt.body)
		if rec.Code != tt.want.Status() || decodeError(t, rec).Code != tt.want {
			t.Errorf("%s: got %d %s", tt.body, rec.Code, rec.Body)
		}
	}
}

func TestEnvironmentAudit(t *testing.T) {
	const id = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	h := newHarness(t)
	rec := h.do(t, http.MethodPost, "/v1/environments/list", `{"account":null}`)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" || !strings.Contains(h.logs.String(), `"account":"work","refs":null`) {
		t.Fatalf("list with default account: %d %s", rec.Code, h.logs)
	}

	h.srv.SetPolicy(mustPolicy(t, policy.Rule{Principals: []string{"node:nLAPTOP"}, Environments: []string{id}}))
	for _, tt := range []struct {
		account, decision string
		status            int
	}{
		{"null", "allow", http.StatusOK},
		{`"personal"`, "deny", http.StatusForbidden},
		{`"unknown"`, "error", http.StatusBadRequest},
	} {
		h.logs.Reset()
		rec := h.do(t, http.MethodPost, "/v1/environments/secrets", `{"id":"`+id+`","account":`+tt.account+`,"reveal":true}`)
		if rec.Code != tt.status || !strings.Contains(h.logs.String(), `"refs":["environment:`+id+`"],"decision":"`+tt.decision+`"`) {
			t.Errorf("want %s with Environment ID, got %d %s", tt.decision, rec.Code, h.logs)
		}
	}
}
