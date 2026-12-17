package opcli

import (
	"context"
	"strings"

	"github.com/sylr/op-broker/internal/api"
)

// EnvironmentList implements Runner.
func (e *Exec) EnvironmentList(ctx context.Context, account string) ([]api.Environment, error) {
	if !api.ValidAccountID(account) {
		return nil, &Error{Code: api.CodeInternal}
	}
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer func() { <-e.sem }()
	return e.inventory(ctx, account)
}

func (e *Exec) inventory(ctx context.Context, account string) ([]api.Environment, error) {
	out, err := e.invoke(ctx, nil, nil, "environment", "list", "--account="+account, "--format=json")
	if err != nil {
		return nil, err
	}
	envs, err := api.ParseEnvironments(out)
	if err != nil {
		return nil, &Error{Code: api.CodeOpFailed}
	}
	return envs, nil
}

// EnvironmentSecrets keeps both inventory checks and the reveal in one
// queue slot. op accepts positional names as well as IDs. Use its explicit
// JSON ID input instead, and refuse a missing or ambiguous ID on either
// side of the read since the secret records don't identify their parent.
func (e *Exec) EnvironmentSecrets(ctx context.Context, account, id string, allow func(api.Environment) bool) ([]api.EnvironmentSecret, error) {
	if !api.ValidAccountID(account) || !api.ValidEnvironmentID(id) || allow == nil {
		return nil, &Error{Code: api.CodeInternal}
	}
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer func() { <-e.sem }()
	if err := e.checkEnvironment(ctx, account, id, allow); err != nil {
		return nil, err
	}
	input := []byte(`{"id":"` + id + `"}` + "\n")
	out, err := e.invoke(ctx, input, nil, "environment", "secret", "list", "--account="+account, "--reveal", "--format=json", "-")
	if err != nil {
		return nil, err
	}
	secrets, err := api.ParseEnvironmentSecrets(out)
	if err != nil {
		return nil, &Error{Code: api.CodeOpFailed}
	}
	if err := e.checkEnvironment(ctx, account, id, allow); err != nil {
		return nil, err
	}
	return secrets, nil
}

func (e *Exec) checkEnvironment(ctx context.Context, account, id string, allow func(api.Environment) bool) error {
	envs, err := e.inventory(ctx, account)
	if err != nil {
		return err
	}
	found := false
	for _, env := range envs {
		if env.ID == id {
			if !allow(env) {
				return &Error{Code: api.CodeDenied}
			}
			found = true
		} else if strings.EqualFold(env.Name, id) {
			return &Error{Code: api.CodeNotFound}
		}
	}
	if !found {
		return &Error{Code: api.CodeNotFound}
	}
	return nil
}
