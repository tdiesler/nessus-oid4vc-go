package cmd

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/gate"
)

// NewGateCmd builds the gate command, grouping the boarding gate
// service's operations. With no subcommand it displays help.
func NewGateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gate",
		Short: "Run the airport demo's boarding gate service",
	}
	cmd.AddCommand(NewGateRunCmd())
	return cmd
}

// GateRunOpts ==========================================================================================================

// GateRunOpts holds gate run's flag values; it has none.
type GateRunOpts struct{}

// NewGateRunOpts constructs a GateRunOpts.
func NewGateRunOpts() *GateRunOpts {
	return &GateRunOpts{}
}

// Run starts the boarding gate service this project's AppConfig
// configures in the foreground, blocking until SIGINT/SIGTERM.
func (o *GateRunOpts) Run() error {
	cfg, err := co.GetAppConfig()
	if err != nil {
		return err
	}
	service, err := gate.NewService(cfg.Gate)
	if err != nil {
		return err
	}
	if err = service.Start(); err != nil {
		return err
	}
	co.InfoF("Boarding gate %s listening, wallets present at %s", cfg.Gate.Name, service.RequestUrl())

	// Wait for a signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	co.InfoF("Boarding gate shutting down")
	return service.Shutdown()
}

// NewGateRunCmd builds the gate run command.
func NewGateRunCmd() *cobra.Command {
	opts := NewGateRunOpts()
	return &cobra.Command{
		Use:   "run",
		Short: "Run the boarding gate service in the foreground",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.Run()
		},
	}
}
