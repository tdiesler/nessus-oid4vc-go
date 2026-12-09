package cmd

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/checkin"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
)

// NewCheckinCmd builds the checkin command, grouping the check-in
// service's operations. With no subcommand it displays help.
func NewCheckinCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "checkin",
		Short: "Run the airport demo's check-in service",
	}
	cmd.AddCommand(NewCheckinRunCmd())
	return cmd
}

// CheckinRunOpts ==========================================================================================================

// CheckinRunOpts holds checkin run's flag values; it has none.
type CheckinRunOpts struct{}

// NewCheckinRunOpts constructs a CheckinRunOpts.
func NewCheckinRunOpts() *CheckinRunOpts {
	return &CheckinRunOpts{}
}

// Run starts the check-in service this project's AppConfig configures in
// the foreground, blocking until SIGINT/SIGTERM.
func (o *CheckinRunOpts) Run() error {
	cfg, err := co.GetAppConfig()
	if err != nil {
		return err
	}
	service, err := checkin.NewService(cfg.Checkin)
	if err != nil {
		return err
	}
	if err = service.Start(); err != nil {
		return err
	}
	co.InfoF("Check-in service listening, wallets present at %s", service.RequestUrl())

	// Wait for a signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	co.InfoF("Check-in service shutting down")
	return service.Shutdown()
}

// NewCheckinRunCmd builds the checkin run command.
func NewCheckinRunCmd() *cobra.Command {
	opts := NewCheckinRunOpts()
	return &cobra.Command{
		Use:   "run",
		Short: "Run the check-in service in the foreground",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.Run()
		},
	}
}
