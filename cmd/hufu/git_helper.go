// Credential-helper stdout is reserved for Git's credential protocol.
// store/erase are no-ops and never open a session or consult secure storage.
package main

import (
	"context"

	"github.com/bloodarea/hufu/internal/githelper"
	"github.com/spf13/cobra"
)

type lazyTokenRequester struct{ cfg *clientConfig }

func (r lazyTokenRequester) RequestToken(ctx context.Context, query githelper.Query) (githelper.ShortToken, error) {
	ctx, cancel := r.cfg.controlContext(ctx)
	defer cancel()
	session, err := r.cfg.connect(ctx, false)
	if err != nil {
		return githelper.ShortToken{}, githelper.ErrUnavailable
	}
	defer session.Close()
	return (&githelper.RPCClient{Session: session}).RequestToken(ctx, query)
}
func newGitHelperCommand(cfg *clientConfig) *cobra.Command {
	return &cobra.Command{Use: "git-helper <get|store|erase>", Short: "Git credential helper using short-lived server credentials", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			helper := &githelper.Helper{Requester: lazyTokenRequester{cfg: cfg}}
			return helper.Run(cmd.Context(), args[0], cmd.InOrStdin(), cmd.OutOrStdout())
		}}
}
