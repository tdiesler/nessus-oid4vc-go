package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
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

// Run answers the OpenID4VP presentation request o.RequestUri — an
// openid4vp:// request, or a verifier's http(s) request endpoint — with
// the credentials o.User holds with o.Issuer (see holder.Wallet.Present),
// and prints the DCQL query the verifier asked to satisfy, which credential
// it presented for each credential query with the claims it disclosed and
// withheld, the credential offer the verifier answered with, if any, and
// a boarding gate's decision to board.
func (o *VpPresentOpts) Run() error {
	w, err := holder.NewWallet(o.Issuer, o.User)
	if err != nil {
		return err
	}

	summary, err := w.Present(o.RequestUri)
	if err != nil {
		return err
	}
	return o.printSummary(summary)
}

// NewVpPresentCmd builds the vp present command.
func NewVpPresentCmd() *cobra.Command {
	opts := NewVpPresentOpts()
	cmd := &cobra.Command{
		Use:   "present <request-uri>",
		Short: "Answer an OpenID4VP presentation request (openid4vp://... or a verifier's http(s) request endpoint)",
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

// Private -----------------------------------------------------------------------------------------------------------

// printSummary prints what a presentation did: the verifier's DCQL query,
// a line per presented credential, and the received offer.
func (o *VpPresentOpts) printSummary(summary *holder.PresentationSummary) error {
	query, err := json.Marshal(summary.DcqlQuery)
	if err != nil {
		return err
	}
	fmt.Printf("Verifier %s (%s) asks for:\n%s\n", summary.VerifierName, summary.Verifier, query)

	fmt.Println("\nPresenting:")
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, presented := range summary.Presented {
		claims := "disclosed: " + strings.Join(presented.Disclosed, ", ")
		if presented.Full {
			claims = "full credential, requested: " + strings.Join(presented.Disclosed, ", ")
		}
		if len(presented.Withheld) > 0 {
			claims += "  withheld: " + strings.Join(presented.Withheld, ", ")
		}
		_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", presented.QueryId, presented.CredentialId, presented.Format, claims)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	if summary.Offer != nil {
		fmt.Printf("\nReceived credential offer: %s\n", summary.Offer.OfferLink())
	}
	if summary.Board {
		fmt.Println("\nBoarding: accepted")
	}
	return nil
}
