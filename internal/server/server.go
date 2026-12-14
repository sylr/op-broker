// Package server implements the opbd HTTP API.
package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/sylr/op-broker/internal/api"
	"github.com/sylr/op-broker/internal/opcli"
	"github.com/sylr/op-broker/internal/policy"
	"github.com/sylr/op-broker/internal/ref"
)

// WhoIser identifies the tailnet node behind a remote address.
type WhoIser interface {
	WhoIs(ctx context.Context, remoteAddr string) (policy.Identity, error)
}

// Config configures a Server.
type Config struct {
	WhoIs  WhoIser
	Policy *policy.Policy
	Runner opcli.Runner
	// Accounts maps account aliases to 1Password account UUIDs. Requests
	// name an alias, or none for DefaultAccount; op is only ever given the
	// UUIDs configured here.
	Accounts       map[string]string
	DefaultAccount string
	Logger         *slog.Logger
	// Hosts lists the accepted values of the Host header (names and IPs,
	// without port). Requests for any other host are rejected.
	Hosts []string
	// RequestTimeout bounds the whole handling of a request, including time
	// spent waiting for the op queue.
	RequestTimeout time.Duration
}

// Server serves the broker API.
type Server struct {
	whois          WhoIser
	runner         opcli.Runner
	accounts       map[string]string
	defaultAccount string
	log            *slog.Logger
	hosts          map[string]bool
	requestTimeout time.Duration
	policy         atomic.Pointer[policy.Policy]
	mux            *http.ServeMux
	prefix         string
	inflight       chan struct{}
}

// New returns a server.
func New(cfg Config) *Server {
	s := &Server{
		whois:          cfg.WhoIs,
		runner:         cfg.Runner,
		accounts:       maps.Clone(cfg.Accounts),
		defaultAccount: cfg.DefaultAccount,
		log:            cfg.Logger,
		hosts:          make(map[string]bool),
		requestTimeout: cfg.RequestTimeout,
		mux:            http.NewServeMux(),
		inflight:       make(chan struct{}, MaxInflight),
	}
	for _, h := range cfg.Hosts {
		s.hosts[normalizeHost(h)] = true
	}
	s.policy.Store(cfg.Policy)
	if cfg.Policy.Private() {
		s.prefix = api.PrivatePrefix
	}
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
	})
	s.mux.HandleFunc("POST "+s.prefix+"/v1/resolve", s.handleResolve)
	s.mux.HandleFunc("POST "+s.prefix+"/v1/item", s.handleItem)
	s.mux.HandleFunc("POST "+s.prefix+"/v1/environments/list", s.handleEnvironmentList)
	s.mux.HandleFunc("POST "+s.prefix+"/v1/environments/secrets", s.handleEnvironmentSecrets)
	return s
}

// SetPolicy atomically replaces the policy, e.g. on configuration reload.
// The policy must have been compiled against the server's accounts.
func (s *Server) SetPolicy(p *policy.Policy) { s.policy.Store(p) }

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// This is a CLI-only API: refuse anything a browser could send, and
	// any Host that is not ours (DNS rebinding).
	if r.Header.Get("Origin") != "" || !s.hosts[normalizeHost(r.Host)] {
		s.log.Info("access",
			slog.String("op", r.URL.Path),
			slog.String("remote", r.RemoteAddr),
			slog.String("decision", "error"),
			slog.String("code", string(api.CodeBadRequest)),
			slog.String("reason", "foreign origin or host"))
		writeError(w, api.CodeBadRequest, nil)
		return
	}
	if s.prefix != "" && r.TLS == nil {
		writeError(w, api.CodeDenied, nil)
		return
	}
	if strings.HasPrefix(r.URL.Path, s.prefix+"/v1/") {
		select {
		case s.inflight <- struct{}{}:
			defer func() { <-s.inflight }()
		default:
			writeError(w, api.CodeBusy, nil)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

// whoisTimeout bounds the identification of a caller.
const whoisTimeout = 5 * time.Second

// MaxInflight bounds the number of API requests handled concurrently.
const MaxInflight = 64

// event accumulates the fields of one audit log entry.
type event struct {
	start   time.Time
	remote  string
	id      policy.Identity
	policy  *policy.Policy
	op      string
	account string // alias
	refs    []string
}

func (s *Server) audit(e *event, decision string, code api.Code) {
	attrs := []any{
		slog.String("op", e.op),
		slog.String("remote", e.remote),
		slog.String("login", e.id.LoginName),
		slog.String("node_id", e.id.StableID),
		slog.String("node", e.id.NodeName),
		slog.Any("tags", e.id.Tags),
		slog.String("account", e.account),
		slog.Any("refs", e.refs),
		slog.String("decision", decision),
		slog.Int64("duration_ms", time.Since(e.start).Milliseconds()),
	}
	if code != "" {
		attrs = append(attrs, slog.String("code", string(code)))
	}
	s.log.Info("access", attrs...)
}

// begin performs the checks common to API endpoints and identifies the
// caller. It returns false if a response has already been written.
func (s *Server) begin(ctx context.Context, w http.ResponseWriter, r *http.Request, e *event, dst any) bool {
	e.remote = r.RemoteAddr
	whoisCtx, cancel := context.WithTimeout(ctx, whoisTimeout)
	id, err := s.whois.WhoIs(whoisCtx, r.RemoteAddr)
	cancel()
	if err != nil {
		s.log.Error("whois failed", slog.String("remote", r.RemoteAddr), slog.String("error", err.Error()))
		s.audit(e, "error", api.CodeInternal)
		writeError(w, api.CodeInternal, nil)
		return false
	}
	e.id = id
	// Enrollment and resource checks must use the same policy across reloads.
	e.policy = s.policy.Load()
	if e.policy.Private() != (s.prefix != "") || !e.policy.Admits(id) {
		s.audit(e, "deny", api.CodeDenied)
		writeError(w, api.CodeDenied, nil)
		return false
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		s.audit(e, "error", api.CodeBadRequest)
		writeError(w, api.CodeBadRequest, nil)
		return false
	}
	if err := decodeStrict(w, r, dst); err != nil {
		s.audit(e, "error", api.CodeBadRequest)
		writeError(w, api.CodeBadRequest, nil)
		return false
	}
	return true
}

// resolveAccount returns the UUID of the account named by name, an alias or
// a configured account UUID, or of the default account if name is empty. It
// returns false if a response has already been written. Unknown accounts
// get CodeUnknownAccount, whose response does not tell which accounts exist.
func (s *Server) resolveAccount(w http.ResponseWriter, e *event, name string) (string, bool) {
	name = cmp.Or(name, s.defaultAccount)
	alias, uuid := name, s.accounts[name]
	if uuid == "" && api.ValidAccountID(name) {
		for a, u := range s.accounts {
			if u == name {
				alias, uuid = a, u
			}
		}
	}
	if uuid == "" {
		// Only well-formed names are logged.
		if api.ValidAccount(name) {
			e.account = name
		}
		s.audit(e, "error", api.CodeUnknownAccount)
		writeError(w, api.CodeUnknownAccount, nil)
		return "", false
	}
	// Authorization and the audit log use e.account: it must be set to the
	// alias, whichever name the request used.
	e.account = alias
	return uuid, true
}

func (s *Server) handleResolve(w http.ResponseWriter, r *http.Request) {
	e := &event{start: time.Now(), op: "read-field"}
	ctx, cancel := context.WithTimeout(r.Context(), s.requestTimeout)
	defer cancel()
	var req api.ResolveRequest
	if !s.begin(ctx, w, r, e, &req) {
		return
	}
	account, ok := s.resolveAccount(w, e, req.Account)
	if !ok {
		return
	}
	if len(req.Refs) == 0 || len(req.Refs) > api.MaxRefs {
		s.audit(e, "error", api.CodeBadRequest)
		writeError(w, api.CodeBadRequest, nil)
		return
	}

	// Parse and de-duplicate. Several client strings may map to the same
	// canonical ref; each canonical ref is resolved once.
	byCanonical := make(map[string]ref.Ref)
	canonicalOf := make(map[string]string, len(req.Refs))
	seen := make(map[string]bool, len(req.Refs))
	var invalid []string
	for _, raw := range req.Refs {
		if seen[raw] {
			continue
		}
		seen[raw] = true
		parsed, err := ref.Parse(raw)
		if err != nil {
			invalid = append(invalid, raw)
			continue
		}
		c := parsed.String()
		canonicalOf[raw] = c
		if _, ok := byCanonical[c]; !ok {
			byCanonical[c] = parsed
			e.refs = append(e.refs, c)
		}
	}
	if len(invalid) > 0 {
		s.audit(e, "error", api.CodeBadRequest)
		writeError(w, api.CodeBadRequest, invalid)
		return
	}

	// Authorize every ref before running anything.
	pol := e.policy
	deniedCanonical := make(map[string]bool)
	for c, parsed := range byCanonical {
		if !pol.AllowField(e.id, e.account, parsed) {
			deniedCanonical[c] = true
		}
	}
	if len(deniedCanonical) > 0 {
		var denied []string
		for _, raw := range req.Refs {
			if c, ok := canonicalOf[raw]; ok && deniedCanonical[c] {
				denied = append(denied, raw)
				deniedCanonical[c] = false // report each once
			}
		}
		s.audit(e, "deny", api.CodeDenied)
		writeError(w, api.CodeDenied, denied)
		return
	}

	values := make(map[string]string, len(byCanonical))
	total := 0
	for _, c := range e.refs {
		out, err := s.runner.Read(ctx, account, byCanonical[c])
		if err != nil {
			code := runnerCode(err)
			s.audit(e, "error", code)
			writeError(w, code, nil)
			return
		}
		if !utf8.Valid(out) {
			s.audit(e, "error", api.CodeUnsupportedValue)
			writeError(w, api.CodeUnsupportedValue, nil)
			return
		}
		if total += len(out); total > api.MaxValueBytes {
			s.audit(e, "error", api.CodeTooLarge)
			writeError(w, api.CodeTooLarge, nil)
			return
		}
		values[c] = string(out)
	}

	resp := api.ResolveResponse{Values: make(map[string]string, len(canonicalOf))}
	for raw, c := range canonicalOf {
		resp.Values[raw] = values[c]
	}
	s.respond(w, e, resp)
}

func (s *Server) respond(w http.ResponseWriter, e *event, resp any) {
	// Encode before answering: JSON escaping can expand values, and the
	// client refuses bodies over api.MaxResponseBytes.
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil || body.Len() > api.MaxResponseBytes {
		s.audit(e, "error", api.CodeTooLarge)
		writeError(w, api.CodeTooLarge, nil)
		return
	}
	s.audit(e, "allow", "")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(body.Bytes())
}

func (s *Server) handleItem(w http.ResponseWriter, r *http.Request) {
	e := &event{start: time.Now(), op: "read-item"}
	ctx, cancel := context.WithTimeout(r.Context(), s.requestTimeout)
	defer cancel()
	var req api.ItemRequest
	if !s.begin(ctx, w, r, e, &req) {
		return
	}
	account, ok := s.resolveAccount(w, e, req.Account)
	if !ok {
		return
	}
	if ref.ValidComponent(req.Vault) != nil || ref.ValidComponent(req.Item) != nil || req.Item == "-" {
		s.audit(e, "error", api.CodeBadRequest)
		writeError(w, api.CodeBadRequest, nil)
		return
	}
	e.refs = []string{"op://" + req.Vault + "/" + req.Item}
	if !e.policy.AllowItem(e.id, e.account, req.Vault, req.Item) {
		s.audit(e, "deny", api.CodeDenied)
		writeError(w, api.CodeDenied, e.refs)
		return
	}

	out, err := s.runner.ItemGet(ctx, account, req.Vault, req.Item)
	if err != nil {
		code := runnerCode(err)
		s.audit(e, "error", code)
		writeError(w, code, nil)
		return
	}
	if !json.Valid(out) {
		s.audit(e, "error", api.CodeOpFailed)
		writeError(w, api.CodeOpFailed, nil)
		return
	}
	s.audit(e, "allow", "")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(out)
}

func runnerCode(err error) api.Code {
	if oe, ok := errors.AsType[*opcli.Error](err); ok {
		return oe.Code
	}
	return api.CodeInternal
}

// decodeStrict decodes exactly one JSON value with no unknown fields and no
// trailing data.
func decodeStrict(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, api.MaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}

func writeError(w http.ResponseWriter, code api.Code, refs []string) {
	writeJSON(w, code.Status(), api.ErrorBody{Error: api.ErrorDetail{
		Code:    code,
		Message: code.Message(),
		Refs:    refs,
	}})
}

func normalizeHost(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	return strings.ToLower(h)
}
