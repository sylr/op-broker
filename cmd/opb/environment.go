package main

import (
	"encoding/json"
	"errors"

	"github.com/spf13/cobra"

	"github.com/sylr/op-broker/internal/client"
)

func newEnvironmentCmd(g *globals) *cobra.Command {
	cmd := newGroupCmd("environment", "Read explicitly granted 1Password Environments")
	var format string
	cmd.PersistentFlags().StringVar(&format, "format", "json", "output format (only json is supported)")
	_ = cmd.RegisterFlagCompletionFunc("format", cobra.FixedCompletions([]cobra.Completion{"json"}, cobra.ShellCompDirectiveNoFileComp))
	cmd.PersistentPreRunE = func(*cobra.Command, []string) error {
		if format != "json" {
			return errors.New("only --format=json is supported")
		}
		return nil
	}
	list := &cobra.Command{
		Use:               "list",
		Short:             "List granted Environment IDs and names as JSON",
		Args:              usageArgs(cobra.NoArgs),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.connect(cmd.Context(), client.Pin{})
			if err != nil {
				return err
			}
			defer c.Close()
			envs, err := c.Environments(cmd.Context())
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(envs)
		},
	}
	secret := newGroupCmd("secret", "Read Environment secrets")
	var reveal bool
	values := &cobra.Command{
		Use:               "list <environment-id> --reveal",
		Short:             "Print all Environment secrets in clear as JSON",
		Args:              usageArgs(cobra.ExactArgs(1)),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !reveal {
				return &usageError{cmd, errors.New("--reveal is required")}
			}
			c, err := g.connect(cmd.Context(), client.Pin{})
			if err != nil {
				return err
			}
			defer c.Close()
			secrets, err := c.EnvironmentSecrets(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(secrets)
		},
	}
	values.Flags().BoolVar(&reveal, "reveal", false, "include all values, even concealed ones (required)")
	secret.AddCommand(values)
	cmd.AddCommand(list, secret)
	return cmd
}
