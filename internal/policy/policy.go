// Package policy decides which tailnet callers may read which secrets.
//
// A rule grants its resource permissions to any of its principals (the
// principals of a rule are ORed), in the accounts it lists. A rule that lists
// no accounts applies to the default account only, never to all of them:
// the same vault name (e.g. "Private") exists in every account. Anything not
// granted by some rule is denied.
package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sylr/op-broker/internal/api"
	"github.com/sylr/op-broker/internal/ref"
)

// Identity is a caller as identified by Tailscale WhoIs.
type Identity struct {
	LoginName string   // owner of the node; ignored for tagged nodes
	StableID  string   // Node.StableID
	Expired   bool     // node key has expired
	NodeName  string   // Node.ComputedName, for logs only
	Tags      []string // ACL tags, e.g. "tag:ci"
}

// Tagged reports whether the node is tagged. A tagged node's identity is its
// tags: its UserProfile may still be the user who created it.
func (id Identity) Tagged() bool { return len(id.Tags) > 0 }

// Rule is a policy rule as written in the configuration file.
type Rule struct {
	Principals []string `yaml:"principals"`
	// Accounts lists the aliases of the accounts the rule applies to. Empty
	// means the default account only.
	Accounts     []string `yaml:"accounts"`
	Read         []string `yaml:"read"`
	Items        []string `yaml:"items"`
	Environments []string `yaml:"environments"`
}

// Policy is a compiled, validated set of rules.
type Policy struct {
	clients map[string]bool // nil for ordinary deployments
	rules   []rule
}

// CompilePrivate validates enrollment and grants as a single immutable snapshot.
func CompilePrivate(rules []Rule, accounts []string, defaultAccount string, clients []string) (*Policy, error) {
	p, err := Compile(rules, accounts, defaultAccount)
	if err != nil {
		return nil, err
	}
	p.clients = make(map[string]bool, len(clients))
	for _, id := range clients {
		if !api.ValidNodeID(id) || p.clients[id] {
			return nil, errors.New("private_nodes: invalid or duplicate client ID")
		}
		p.clients[id] = true
	}
	for i, r := range p.rules {
		if len(rules[i].Accounts) == 0 {
			return nil, fmt.Errorf("private_nodes: rule %d needs explicit accounts", i)
		}
		for _, pr := range r.principals {
			if pr.kind != principalNode || !p.clients[pr.value] {
				return nil, fmt.Errorf("private_nodes: rule %d must name only enrolled nodes", i)
			}
		}
	}
	return p, nil
}

func (p *Policy) Private() bool { return p.clients != nil }

// Admits checks enrollment before account and resource selection.
func (p *Policy) Admits(id Identity) bool {
	return !p.Private() || (!id.Expired && !id.Tagged() && p.clients[id.StableID])
}

type principalKind int

const (
	principalUser principalKind = iota
	principalTag
	principalNode
)

type principal struct {
	kind  principalKind
	value string
}

type rule struct {
	principals   []principal
	accounts     []string
	read         []pattern
	items        []pattern
	environments []string
}

// pattern is a list of segments. "*" matches exactly one segment and a final
// "**" matches one or more remaining segments.
type pattern []string

// Compile validates rules and returns the policy. accounts are the aliases
// of the configured accounts, and defaultAccount the one rules without
// accounts apply to. Any invalid principal or pattern, or unknown account,
// is an error.
func Compile(rules []Rule, accounts []string, defaultAccount string) (*Policy, error) {
	if !slices.Contains(accounts, defaultAccount) {
		return nil, fmt.Errorf("unknown default account %q", defaultAccount)
	}
	p := &Policy{}
	for i, r := range rules {
		var cr rule
		if len(r.Principals) == 0 {
			return nil, fmt.Errorf("rule %d: no principals", i)
		}
		if len(r.Read) == 0 && len(r.Items) == 0 && len(r.Environments) == 0 {
			return nil, fmt.Errorf("rule %d: no resource grants", i)
		}
		for _, a := range r.Accounts {
			if !slices.Contains(accounts, a) {
				return nil, fmt.Errorf("rule %d: unknown account %q", i, a)
			}
		}
		cr.accounts = slices.Clone(r.Accounts)
		if len(cr.accounts) == 0 {
			cr.accounts = []string{defaultAccount}
		}
		for _, s := range r.Principals {
			pr, err := parsePrincipal(s)
			if err != nil {
				return nil, fmt.Errorf("rule %d: %w", i, err)
			}
			cr.principals = append(cr.principals, pr)
		}
		for _, s := range r.Read {
			pat, err := parseReadPattern(s)
			if err != nil {
				return nil, fmt.Errorf("rule %d: read pattern %q: %w", i, s, err)
			}
			cr.read = append(cr.read, pat)
		}
		for _, s := range r.Items {
			pat, err := parseItemPattern(s)
			if err != nil {
				return nil, fmt.Errorf("rule %d: items pattern %q: %w", i, s, err)
			}
			cr.items = append(cr.items, pat)
		}
		for _, id := range r.Environments {
			if !api.ValidEnvironmentID(id) {
				return nil, fmt.Errorf("rule %d: invalid Environment ID %q", i, id)
			}
			cr.environments = append(cr.environments, id)
		}
		p.rules = append(p.rules, cr)
	}
	return p, nil
}

// AllowField reports whether id may read the field referenced by r in the
// account with alias account. The query part of the reference is not
// considered: a grant covers every attribute of a field.
func (p *Policy) AllowField(id Identity, account string, r ref.Ref) bool {
	segs := r.Segments()
	for _, cr := range p.rules {
		if cr.matches(id, account) && slices.ContainsFunc(cr.read, func(pat pattern) bool { return pat.match(segs) }) {
			return true
		}
	}
	return false
}

// AllowItem reports whether id may read the whole item in the account with
// alias account. Only items patterns are considered: field grants never
// imply item access.
func (p *Policy) AllowItem(id Identity, account, vault, item string) bool {
	segs := []string{vault, item}
	for _, cr := range p.rules {
		if cr.matches(id, account) && slices.ContainsFunc(cr.items, func(pat pattern) bool { return pat.match(segs) }) {
			return true
		}
	}
	return false
}

// Environments returns the exact IDs granted to this caller in this account.
// Discovery and direct reads use the same set, independent of vault patterns.
func (p *Policy) Environments(id Identity, account string) map[string]bool {
	grants := make(map[string]bool)
	for _, cr := range p.rules {
		if cr.matches(id, account) {
			for _, env := range cr.environments {
				grants[env] = true
			}
		}
	}
	return grants
}

// matches reports whether the rule applies to id in account.
func (r rule) matches(id Identity, account string) bool {
	return slices.Contains(r.accounts, account) && r.matchesIdentity(id)
}

func (r rule) matchesIdentity(id Identity) bool {
	for _, pr := range r.principals {
		switch pr.kind {
		case principalUser:
			if !id.Tagged() && id.LoginName != "" && strings.EqualFold(pr.value, id.LoginName) {
				return true
			}
		case principalTag:
			if slices.Contains(id.Tags, pr.value) {
				return true
			}
		case principalNode:
			if id.StableID != "" && pr.value == id.StableID {
				return true
			}
		}
	}
	return false
}

func parsePrincipal(s string) (principal, error) {
	kind, value, ok := strings.Cut(s, ":")
	if !ok || value == "" {
		return principal{}, fmt.Errorf("invalid principal %q: want user:<login>, tag:<name> or node:<stable-id>", s)
	}
	switch kind {
	case "user":
		return principal{principalUser, value}, nil
	case "tag":
		// Tailscale reports tags with their "tag:" prefix.
		return principal{principalTag, s}, nil
	case "node":
		return principal{principalNode, value}, nil
	default:
		return principal{}, fmt.Errorf("invalid principal %q: unknown kind %q", s, kind)
	}
}

func parseSegments(s string) (pattern, error) {
	rest, ok := strings.CutPrefix(s, "op://")
	if !ok {
		return nil, errors.New("must start with op://")
	}
	if strings.Contains(rest, "?") {
		return nil, errors.New("query parameters are not allowed in patterns")
	}
	pat := pattern(strings.Split(rest, "/"))
	for i, seg := range pat {
		switch seg {
		case "*":
		case "**":
			if i != len(pat)-1 {
				return nil, errors.New(`"**" is only allowed as the last segment`)
			}
		default:
			if err := ref.ValidComponent(seg); err != nil {
				return nil, err
			}
		}
	}
	return pat, nil
}

func parseReadPattern(s string) (pattern, error) {
	pat, err := parseSegments(s)
	if err != nil {
		return nil, err
	}
	if pat[len(pat)-1] == "**" {
		if len(pat) > 4 {
			return nil, errors.New("too many segments")
		}
		return pat, nil
	}
	if len(pat) != 3 && len(pat) != 4 {
		return nil, errors.New("must be op://vault/item/[section/]field (or end with **)")
	}
	return pat, nil
}

func parseItemPattern(s string) (pattern, error) {
	pat, err := parseSegments(s)
	if err != nil {
		return nil, err
	}
	if len(pat) != 2 || slices.Contains(pat, "**") {
		return nil, errors.New("must be op://vault/item (wildcard * allowed)")
	}
	return pat, nil
}

func (pat pattern) match(segs []string) bool {
	for i, p := range pat {
		if p == "**" {
			return len(segs) > i
		}
		if i >= len(segs) {
			return false
		}
		if p != "*" && !strings.EqualFold(p, segs[i]) {
			return false
		}
	}
	return len(segs) == len(pat)
}
