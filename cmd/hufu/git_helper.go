// Credential-helper stdout is reserved for Git's credential protocol.
// store/erase are no-ops and never open a session or consult secure storage.
package main

import (
	"context"

	"github.com/bloodarea/hufu/internal/githelper"
	"github.com/spf13/cobra"
)

type lazyTokenRequester struct {
	cfg       *clientConfig
	allowPush bool
}

func (r lazyTokenRequester) RequestToken(ctx context.Context, query githelper.Query) (githelper.ShortToken, error) {
	ctx, cancel := r.cfg.controlContext(ctx)
	defer cancel()
	session, err := r.cfg.connect(ctx, false)
	if err != nil {
		return githelper.ShortToken{}, githelper.ErrUnavailable
	}
	defer session.Close()
	rpc := &githelper.RPCClient{Session: session}
	if r.allowPush {
		return rpc.RequestPushToken(ctx, query)
	}
	return rpc.RequestToken(ctx, query)
}
func newGitHelperCommand(cfg *clientConfig) *cobra.Command {
	var allowPush bool
	cmd := &cobra.Command{Use: "git-helper <get|store|erase>", Short: "Git credential helper using short-lived server credentials", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			helper := &githelper.Helper{Requester: lazyTokenRequester{cfg: cfg, allowPush: allowPush}}
			return helper.Run(cmd.Context(), args[0], cmd.InOrStdin(), cmd.OutOrStdout())
		}}
	cmd.Flags().BoolVar(&allowPush, "allow-push", false, "ask for a repository-scoped write credential (server git:push policy still applies)")
	return cmd
}
