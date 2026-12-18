package opcli

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/sylr/op-broker/internal/api"
)

// InventoryTTL is how long an account's Environment inventory is reused for
// the check before a read. Every op environment list refreshes it. Policy is
// never cached: only which IDs exist and their names.
const InventoryTTL = 30 * time.Second

type cachedInventory struct {
	envs []api.Environment
	at   time.Time
}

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

// inventory lists the account's Environments and refreshes the cache. A
// failed list drops the cached entry. The caller holds the queue slot,
// which also guards the cache.
func (e *Exec) inventory(ctx context.Context, account string) ([]api.Environment, error) {
	if e.inventories == nil {
		e.inventories = map[string]cachedInventory{}
	}
	delete(e.inventories, account)
	out, err := e.invoke(ctx, nil, nil, "environment", "list", "--account="+account, "--format=json")
	if err != nil {
		return nil, err
	}
	envs, err := api.ParseEnvironments(out)
	if err != nil {
		return nil, &Error{Code: api.CodeOpFailed}
	}
	// Round(0) drops the monotonic reading: it stops while a Mac sleeps.
	e.inventories[account] = cachedInventory{envs: slices.Clone(envs), at: e.now().Round(0)}
	return envs, nil
}

// checkBefore checks id against an inventory listed in the last
// InventoryTTL, if any. A refusal from a cached inventory is checked again
// on a fresh one, so that a new Environment or a new matching name is
// usable at once. The caller holds the queue slot.
func (e *Exec) checkBefore(ctx context.Context, account, id string, allow func(api.Environment) bool) error {
	if c, ok := e.inventories[account]; ok && recent(e.now().Round(0).Sub(c.at)) {
		if checkEnvironment(c.envs, id, allow) == nil {
			return nil
		}
	}
	envs, err := e.inventory(ctx, account)
	if err != nil {
		return err
	}
	return checkEnvironment(envs, id, allow)
}

// recent reports whether an inventory of this wall-clock age may be reused.
// A negative age means the clock moved back.
func recent(age time.Duration) bool {
	return age >= 0 && age < InventoryTTL
}

// EnvironmentSecrets keeps the inventory checks and the reveal in one queue
// slot. op accepts positional names as well as IDs. Use its explicit JSON ID
// input instead, and refuse a missing or ambiguous ID since the secret
// records don't identify their parent.
//
// The check before the read may use an inventory up to InventoryTTL old.
// The check after the read always lists a fresh one: it catches a rename
// that would widen a name grant, and a new name clash with id, whatever the
// grant.
func (e *Exec) EnvironmentSecrets(ctx context.Context, account, id string, allow func(api.Environment) bool) ([]api.EnvironmentSecret, error) {
	if !api.ValidAccountID(account) || !api.ValidEnvironmentID(id) || allow == nil {
		return nil, &Error{Code: api.CodeInternal}
	}
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer func() { <-e.sem }()
	if err := e.checkBefore(ctx, account, id, allow); err != nil {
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
	envs, err := e.inventory(ctx, account)
	if err != nil {
		return nil, err
	}
	if err := checkEnvironment(envs, id, allow); err != nil {
		return nil, err
	}
	return secrets, nil
}

func checkEnvironment(envs []api.Environment, id string, allow func(api.Environment) bool) error {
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
