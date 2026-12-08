package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// NewVerifierCmd builds the verifier command, grouping the requesting
// party's OpenID4VP operations against the verifier served alongside an
// issuer. With no subcommand it displays help.
func NewVerifierCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verifier",
		Short: "Request and inspect verifiable presentations",
	}
	cmd.AddCommand(
		NewVerifierRequestCmd(),
		NewVerifierResultCmd())
	return cmd
}

// VerifierRequestOpts =====================================================================================================

// VerifierRequestOpts holds verifier request's flag values. It embeds
// RootOpts for Issuer, shared with every subcommand.
type VerifierRequestOpts struct {
	RootOpts
	DcqlQueryFile string
	Label         string
}

// NewVerifierRequestOpts constructs a VerifierRequestOpts.
func NewVerifierRequestOpts() *VerifierRequestOpts {
	return &VerifierRequestOpts{}
}

// Run has the verifier served alongside o.Issuer create a presentation
// request labelled o.Label for the DCQL query in o.DcqlQueryFile, as the
// issuer's current login user, and prints its request id and
// openid4vp:// request URI.
func (o *VerifierRequestOpts) Run() error {
	data, err := os.ReadFile(o.DcqlQueryFile)
	if err != nil {
		return err
	}
	query, err := protocol.ParseDcqlQuery(data)
	if err != nil {
		return fmt.Errorf("%s: %w", o.DcqlQueryFile, err)
	}
	w, err := holder.NewWallet(o.Issuer, "")
	if err != nil {
		return err
	}

	created, err := w.CreatePresentationRequest(o.Label, query)
	if err != nil {
		return err
	}
	co.InfoF("Created %q presentation request by %q with issuer %q\n", o.Label, w.Username(), w.Issuer().Alias)
	return printJSON(created)
}

// NewVerifierRequestCmd builds the verifier request command.
func NewVerifierRequestCmd() *cobra.Command {
	opts := NewVerifierRequestOpts()
	cmd := &cobra.Command{
		Use:   "request",
		Short: "Create a presentation request for a DCQL query as the current login user",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.Run()
		},
	}
	bindRootOpts(cmd, &opts.RootOpts)
	cmd.Flags().StringVar(&opts.DcqlQueryFile, "dcql-query", "", "File holding the DCQL query (JSON)")
	cmd.Flags().StringVar(&opts.Label, "label", "", "What the request is for, e.g. checkin; names the permission to create it")
	_ = cmd.MarkFlagRequired("dcql-query")
	_ = cmd.MarkFlagRequired("label")
	return cmd
}

// VerifierResultOpts ======================================================================================================

// VerifierResultOpts holds verifier result's flag values and argument. It
// embeds RootOpts for Issuer, shared with every subcommand.
type VerifierResultOpts struct {
	RootOpts
	RequestId string
}

// NewVerifierResultOpts constructs a VerifierResultOpts.
func NewVerifierResultOpts() *VerifierResultOpts {
	return &VerifierResultOpts{}
}

// Run retrieves and prints the result of the presentation request
// o.RequestId, which the issuer's current login user created.
func (o *VerifierResultOpts) Run() error {
	w, err := holder.NewWallet(o.Issuer, "")
	if err != nil {
		return err
	}

	result, err := w.PresentationResult(o.RequestId)
	if err != nil {
		return err
	}
	return printJSON(result)
}

// NewVerifierResultCmd builds the verifier result command.
func NewVerifierResultCmd() *cobra.Command {
	opts := NewVerifierResultOpts()
	cmd := &cobra.Command{
		Use:   "result <request-id>",
		Short: "Show the result of a presentation request the current login user created",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.RequestId = args[0]
			return opts.Run()
		},
	}
	bindRootOpts(cmd, &opts.RootOpts)
	return cmd
}
