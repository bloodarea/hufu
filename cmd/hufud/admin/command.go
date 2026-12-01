// Package admin provides the local hufud administration command tree.
package admin

import (
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/bloodarea/hufu/internal/bind"
	"github.com/spf13/cobra"
)

const localAdminIP = "127.0.0.1"

// NewCommand creates the `hufud admin device ...` Cobra entry point. The
// service is injected so the executable's server bootstrap can own DB and KEK
// lifecycle without exposing secrets through command arguments or output.
func NewCommand(service *bind.Service) *cobra.Command {
	root := &cobra.Command{
		Use:           "admin",
		Short:         "Manage the local Hufu service",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	device := &cobra.Command{Use: "device", Short: "Manage device enrollment"}
	device.AddCommand(listCommand(service), approveCommand(service), rejectCommand(service))
	root.AddCommand(device)
	return root
}

func listCommand(service *bind.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List pending device enrollment requests",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if service == nil {
				return fmt.Errorf("admin: binding service is unavailable")
			}
			requests, err := service.ListPending(cmd.Context())
			if err != nil {
				return err
			}
			return writeRequests(cmd.OutOrStdout(), requests)
		},
	}
}

func approveCommand(service *bind.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "approve <8-digit-code>",
		Short: "Approve and activate a pending device",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if service == nil {
				return fmt.Errorf("admin: binding service is unavailable")
			}
			device, err := service.ApproveCode(cmd.Context(), args[0], localAdminIP, "")
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "approved active device %s\n", device.ID)
			return err
		},
	}
}

func rejectCommand(service *bind.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "reject <8-digit-code>",
		Short: "Reject and invalidate a pending device request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if service == nil {
				return fmt.Errorf("admin: binding service is unavailable")
			}
			if err := service.RejectCode(cmd.Context(), args[0], localAdminIP, ""); err != nil {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "device request rejected")
			return err
		},
	}
}

func writeRequests(out io.Writer, requests []bind.Request) error {
	writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(writer, "ID\tFINGERPRINT\tHOSTNAME\tOS/ARCH\tSOURCE IP\tEXPIRES AT"); err != nil {
		return err
	}
	for _, request := range requests {
		if _, err := fmt.Fprintf(writer, "%s\t%s\t%s\t%s/%s\t%s\t%s\n", request.ID, request.Fingerprint,
			request.Hostname, request.OS, request.Arch, request.ClientIP, request.ExpiresAt.Format("2006-01-02T15:04:05Z07:00")); err != nil {
			return err
		}
	}
	if len(requests) == 0 {
		if _, err := fmt.Fprintln(writer, "(no pending requests)"); err != nil {
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	return nil
}

// NewExecutableCommand returns a command with a configured writer for callers
// which embed the local admin CLI instead of invoking a process.
func NewExecutableCommand(service *bind.Service, output io.Writer) *cobra.Command {
	command := NewCommand(service)
	if output == nil {
		output = os.Stdout
	}
	command.SetOut(output)
	return command
}
