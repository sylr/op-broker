package server

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/sylr/op-broker/internal/api"
)

func (s *Server) handleEnvironmentList(w http.ResponseWriter, r *http.Request) {
	e := &event{start: time.Now(), op: "environment-list"}
	ctx, cancel := context.WithTimeout(r.Context(), s.requestTimeout)
	defer cancel()
	var req api.EnvironmentListRequest
	if !s.begin(ctx, w, r, e, &req) {
		return
	}
	account, ok := s.resolveAccount(w, e, req.Account)
	if !ok {
		return
	}
	grants := e.policy.Environments(e.id, e.account)
	visible := []api.Environment{}
	if len(grants.IDs) > 0 || grants.HasNames() {
		envs, err := s.runner.EnvironmentList(ctx, account)
		if err != nil {
			code := runnerCode(err)
			s.audit(e, "error", code)
			writeError(w, code, nil)
			return
		}
		for _, env := range envs {
			if grants.Allows(env) {
				visible = append(visible, env)
			}
		}
		slices.SortFunc(visible, func(a, b api.Environment) int { return cmp.Compare(a.ID, b.ID) })
	}
	s.respond(w, e, visible)
}

func (s *Server) handleEnvironmentSecrets(w http.ResponseWriter, r *http.Request) {
	e := &event{start: time.Now(), op: "environment-secrets"}
	ctx, cancel := context.WithTimeout(r.Context(), s.requestTimeout)
	defer cancel()
	var req api.EnvironmentSecretsRequest
	if !s.begin(ctx, w, r, e, &req) {
		return
	}
	validID := api.ValidEnvironmentID(req.ID)
	if validID {
		e.refs = []string{"environment:" + req.ID}
	}
	account, ok := s.resolveAccount(w, e, req.Account)
	if !ok {
		return
	}
	if !req.Reveal || !validID {
		s.audit(e, "error", api.CodeBadRequest)
		writeError(w, api.CodeBadRequest, nil)
		return
	}
	grants := e.policy.Environments(e.id, e.account)
	if !grants.IDs[req.ID] && !grants.HasNames() {
		s.audit(e, "deny", api.CodeDenied)
		writeError(w, api.CodeDenied, nil)
		return
	}
	secrets, err := s.runner.EnvironmentSecrets(ctx, account, req.ID, grants.Allows)
	if err != nil {
		code := runnerCode(err)
		// A name grant must not reveal whether an ungranted ID exists.
		if code == api.CodeNotFound && !grants.IDs[req.ID] {
			code = api.CodeDenied
		}
		if code == api.CodeDenied {
			s.audit(e, "deny", code)
		} else {
			s.audit(e, "error", code)
		}
		writeError(w, code, nil)
		return
	}
	s.respond(w, e, secrets)
}
