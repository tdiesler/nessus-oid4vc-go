package cmd

import (
	"github.com/spf13/cobra"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
)

// NewVpCmd builds the vp command, grouping verifiable presentation
// operations. With no subcommand it displays help.
func NewVpCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vp",
		Short: "Manage verifiable presentations",
	}
	cmd.AddCommand(NewVpPresentCmd())
	return cmd
}

// VpPresentOpts ===========================================================================================================

// VpPresentOpts holds vp present's flag values and argument. It embeds
// RootOpts for Issuer, shared with every subcommand.
type VpPresentOpts struct {
	RootOpts
	RequestUri string
	User       string
}

// NewVpPresentOpts constructs a VpPresentOpts.
func NewVpPresentOpts() *VpPresentOpts {
	return &VpPresentOpts{}
}

// Run answers the OpenID4VP presentation request o.RequestUri with the
// credentials o.User holds with o.Issuer (see holder.Wallet.Present), and
// prints which credential it presented for each credential query.
func (o *VpPresentOpts) Run() error {
	w, err := holder.NewWallet(o.Issuer, o.User)
	if err != nil {
		return err
	}

	presented, err := w.Present(o.RequestUri)
	if err != nil {
		return err
	}
	co.InfoF("Presented %d credential(s) for %q with issuer %q\n", len(presented), w.Username(), w.Issuer().Alias)
	return printJSON(presented)
}

// NewVpPresentCmd builds the vp present command.
func NewVpPresentCmd() *cobra.Command {
	opts := NewVpPresentOpts()
	cmd := &cobra.Command{
		Use:   "present <request-uri>",
		Short: "Answer an OpenID4VP presentation request (openid4vp://...)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.RequestUri = args[0]
			return opts.Run()
		},
	}
	bindRootOpts(cmd, &opts.RootOpts)
	cmd.Flags().StringVar(&opts.User, "user", "", "Username (default: the issuer's default user)")
	_ = cmd.RegisterFlagCompletionFunc("user", completeUsername)
	return cmd
}
