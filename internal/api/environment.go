package api

import (
	"encoding/json/v2"
	"errors"
	"regexp"
	"strings"
)

var environmentID = regexp.MustCompile(`^[a-z2-7]{26}$`)

// ValidEnvironmentID accepts only lowercase 1Password IDs, never selectors.
func ValidEnvironmentID(s string) bool { return environmentID.MatchString(s) }

// EnvironmentListRequest is the body of POST /v1/environments/list.
type EnvironmentListRequest struct {
	Account string `json:"account,omitempty"`
}

// Environment is the only metadata exposed to a client.
type Environment struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

var errInvalidEnvironment = errors.New("invalid Environment response")

// ParseEnvironments validates the entire inventory before it can be used
// for authorization or discovery. op also includes timestamps and versions.
func ParseEnvironments(body []byte) ([]Environment, error) {
	var envs []Environment
	if json.Unmarshal(body, &envs) != nil || envs == nil {
		return nil, errInvalidEnvironment
	}
	seen := make(map[string]bool, len(envs))
	for _, env := range envs {
		if !ValidEnvironmentID(env.ID) || seen[env.ID] || strings.TrimSpace(env.Name) == "" || strings.ContainsRune(env.Name, 0) {
			return nil, errInvalidEnvironment
		}
		seen[env.ID] = true
	}
	return envs, nil
}

// EnvironmentSecretsRequest is the body of POST /v1/environments/secrets.
// Even a direct API caller must explicitly request disclosure.
type EnvironmentSecretsRequest struct {
	Account string `json:"account,omitempty"`
	ID      string `json:"id"`
	Reveal  bool   `json:"reveal"`
}

// EnvironmentSecret distinguishes missing and null fields from "" and false.
type EnvironmentSecret struct {
	Name      string  `json:"name"`
	Value     *string `json:"value"`
	Concealed *bool   `json:"concealed"`
	Error     string  `json:"error,omitempty"` // Reject a reported failure even if the record has a value.
}

var secretName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*$`)

// ParseEnvironmentSecrets rejects incomplete or ambiguous results. JSON v2
// rejects duplicate object members, invalid Unicode and trailing data.
// Never propagate a decode error: it can include part of a secret.
func ParseEnvironmentSecrets(body []byte) ([]EnvironmentSecret, error) {
	var secrets []EnvironmentSecret
	if json.Unmarshal(body, &secrets) != nil || secrets == nil {
		return nil, errInvalidEnvironment
	}
	seen := make(map[string]bool, len(secrets))
	for _, s := range secrets {
		if s.Error != "" || !secretName.MatchString(s.Name) || seen[s.Name] || s.Value == nil || s.Concealed == nil || strings.ContainsRune(*s.Value, 0) {
			return nil, errInvalidEnvironment
		}
		seen[s.Name] = true
	}
	return secrets, nil
}
