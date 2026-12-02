package cmd

import (
	"github.com/spf13/cobra"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
)

// NewIssuerCmd builds the issuer command, grouping the holder's issuer
// configuration operations. With no subcommand it displays help.
func NewIssuerCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "issuer",
		Short: "Manage the holder's configured issuers",
	}
	cmd.AddCommand(NewIssuerAddCmd())
	return cmd
}

// IssuerAddOpts ===========================================================================================================

// IssuerAddOpts holds issuer add's flag values: the issuer's Type
// (holder.IssuerKeycloak or holder.IssuerVault), its local Alias
// (defaulting to Type), its issuer URL, the client and redirect URI the
// holder logs in with, the user it acts as by default, and whether it
// becomes the default issuer.
type IssuerAddOpts struct {
	Alias       string
	Client      string
	Default     bool
	RedirectUri string
	Type        string
	Url         string
	User        string
}

// NewIssuerAddOpts constructs an IssuerAddOpts.
func NewIssuerAddOpts() *IssuerAddOpts {
	return &IssuerAddOpts{}
}

// Run adds the issuer o describes to the holder's wallet state (see
// holder.AddIssuer).
func (o *IssuerAddOpts) Run() error {
	issuer := holder.NewIssuer(o.Type, o.Url)
	if o.Alias != "" {
		issuer.WithAlias(o.Alias)
	}
	issuer.DefaultClient = o.Client
	issuer.RedirectUri = o.RedirectUri
	issuer.DefaultUser = o.User

	if err := holder.AddIssuer(issuer, o.Default); err != nil {
		return err
	}
	co.InfoF("Added %s issuer %q at %s", issuer.Type, issuer.Alias, issuer.IssuerURL)
	return nil
}

// NewIssuerAddCmd builds the issuer add command.
func NewIssuerAddCmd() *cobra.Command {
	opts := NewIssuerAddOpts()
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add an issuer to the holder's wallet",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.Run()
		},
	}
	cmd.Flags().StringVar(&opts.Alias, "alias", "", "Local alias for the issuer (default: its type)")
	cmd.Flags().StringVar(&opts.Client, "client", "", "OAuth client ID the holder logs in with")
	cmd.Flags().BoolVar(&opts.Default, "default", false, "Make it the default issuer")
	cmd.Flags().StringVar(&opts.RedirectUri, "redirect-uri", "", "Redirect URI registered for the client")
	cmd.Flags().StringVar(&opts.Type, "type", "", "Issuer type: keycloak or vault")
	cmd.Flags().StringVar(&opts.Url, "url", "", "Issuer URL, the base its discovery documents resolve against")
	cmd.Flags().StringVar(&opts.User, "user", "", "Username the holder acts as by default")
	_ = cmd.MarkFlagRequired("type")
	_ = cmd.MarkFlagRequired("url")
	_ = cmd.RegisterFlagCompletionFunc("type", cobra.FixedCompletions(
		[]string{holder.IssuerKeycloak, holder.IssuerVault}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}
