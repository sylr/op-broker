package client

import (
	"context"
	"errors"
	"net/http"

	"github.com/sylr/op-broker/internal/api"
)

// Environments lists the Environments visible in the selected account.
func (c *Client) Environments(ctx context.Context) ([]api.Environment, error) {
	body, err := c.post(ctx, "/v1/environments/list", api.EnvironmentListRequest{Account: c.account})
	if err != nil {
		return nil, environmentError(err)
	}
	return api.ParseEnvironments(body)
}

// EnvironmentSecrets explicitly requests every value, including concealed ones.
func (c *Client) EnvironmentSecrets(ctx context.Context, id string) ([]api.EnvironmentSecret, error) {
	if !api.ValidEnvironmentID(id) {
		return nil, errors.New("invalid Environment ID")
	}
	body, err := c.post(ctx, "/v1/environments/secrets", api.EnvironmentSecretsRequest{Account: c.account, ID: id, Reveal: true})
	if err != nil {
		return nil, environmentError(err)
	}
	return api.ParseEnvironmentSecrets(body)
}

func environmentError(err error) error {
	e, ok := errors.AsType[*Error](err)
	if !ok {
		return err
	}
	// Older brokers return a plain 404. A missing Environment returns
	// a structured not_found error with the same HTTP status.
	if e.Status == http.StatusNotFound && e.Code == "" {
		return errors.New("broker does not support Environments")
	}
	// Environment errors have no vault references to display.
	e.Refs = nil
	if e.Code == api.CodeOpFailed {
		e.Hint = "the Mac CLI may not support this Environment command or returned unexpected output"
	}
	return e
}
