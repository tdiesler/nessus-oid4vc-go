package cmd

import (
	"fmt"
	"os"
	"strconv"

	"github.com/spf13/cobra"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/holder"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// NewOfferCmd builds the offer command, grouping credential offer
// operations. With no subcommand it displays help.
func NewOfferCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "offer",
		Short: "Manage credential offers",
	}
	cmd.AddCommand(
		NewOfferCreateCmd(),
		NewOfferGetCmd())
	return cmd
}

// OfferCreateOpts =========================================================================================================

// OfferCreateOpts holds offer create's flag values. It embeds RootOpts for
// Issuer, shared with every subcommand.
type OfferCreateOpts struct {
	RootOpts
	CredentialConfigurationId string
	PreAuth                   bool
	TargetUser                string
	TxCode                    bool
	Type                      string
}

// NewOfferCreateOpts constructs an OfferCreateOpts.
func NewOfferCreateOpts() *OfferCreateOpts {
	return &OfferCreateOpts{}
}

// Run has o.Issuer create a credential offer for
// o.CredentialConfigurationId bound to o.TargetUser — a
// pre-authorized_code grant offer with o.PreAuth, an authorization_code
// grant offer otherwise — authenticated as the issuer's current login
// user. The offer stays with the issuer; its CredentialOfferURI is
// delivered to o.TargetUser's wallet (see holder.Wallet.CreateOffer) and
// printed, shaped by o.Type. When that includes a QR code, Run writes it
// to a temporary PNG file and opens it with the system's image viewer.
func (o *OfferCreateOpts) Run() error {
	w, err := holder.NewWallet(o.Issuer, "")
	if err != nil {
		return err
	}

	offer, err := w.CreateOffer(o.CredentialConfigurationId, o.TargetUser, o.PreAuth, o.TxCode, o.Type)
	if err != nil {
		return err
	}

	iss := w.Issuer().Alias
	co.InfoF("Created credential offer %q for %q by %q with issuer %q\n", o.CredentialConfigurationId, o.TargetUser, w.Username(), iss)

	display := map[string]string{}
	if link := offer.OfferLink(); link != "" {
		display["credential_offer_uri"] = link
	} else {
		co.WarnF("QR-only response; nothing delivered to %q's wallet", o.TargetUser)
	}
	if offer.TxCode != "" {
		display["tx_code"] = offer.TxCode
	}
	if len(offer.QrPng) > 0 {
		path, err := o.writeQrCode(offer.QrPng)
		if err != nil {
			return err
		}
		display["qr_code_file"] = path
		if err := holder.OpenWithSystem(path); err != nil {
			co.WarnF("Cannot open QR code: %v", err)
		}
	}
	return printJSON(display)
}

// NewOfferCreateCmd builds the offer create command.
func NewOfferCreateCmd() *cobra.Command {
	opts := NewOfferCreateOpts()
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a credential offer as the current login user",
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.Run()
		},
	}
	bindRootOpts(cmd, &opts.RootOpts)
	cmd.Flags().StringVar(&opts.CredentialConfigurationId, "credential-configuration", "", "Credential configuration id to offer")
	cmd.Flags().BoolVar(&opts.PreAuth, "pre-auth", false, "Offer a pre-authorized_code grant, redeemable without the target user logging in")
	cmd.Flags().StringVar(&opts.TargetUser, "target-user", "", "Username the offer is bound to")
	cmd.Flags().BoolVar(&opts.TxCode, "tx-code", false, "Require a transaction code for redemption (requires --pre-auth)")
	cmd.Flags().StringVar(&opts.Type, "type", protocol.OfferResponseUri, "Response type: uri, uri_qr, or qr")
	_ = cmd.MarkFlagRequired("credential-configuration")
	_ = cmd.MarkFlagRequired("target-user")
	_ = cmd.RegisterFlagCompletionFunc("credential-configuration", completeCredentialConfigurationId)
	_ = cmd.RegisterFlagCompletionFunc("target-user", completeUsername)
	_ = cmd.RegisterFlagCompletionFunc("type", cobra.FixedCompletions(
		[]string{protocol.OfferResponseUri, protocol.OfferResponseUriQr, protocol.OfferResponseQr}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

// Private -----------------------------------------------------------------------------------------------------------

// writeQrCode writes png to a new temporary file, returning its path.
func (o *OfferCreateOpts) writeQrCode(png []byte) (string, error) {
	file, err := os.CreateTemp("", "oid4vc-offer-*.png")
	if err != nil {
		return "", fmt.Errorf("create QR code file: %w", err)
	}
	defer func() { _ = file.Close() }()

	if _, err := file.Write(png); err != nil {
		return "", fmt.Errorf("write QR code file: %w", err)
	}
	return file.Name(), nil
}

// OfferGetOpts ============================================================================================================

// OfferGetOpts holds offer get's flag and argument values. It embeds
// RootOpts for Issuer, shared with every subcommand.
type OfferGetOpts struct {
	RootOpts
	Index int
}

// NewOfferGetOpts constructs an OfferGetOpts.
func NewOfferGetOpts() *OfferGetOpts {
	return &OfferGetOpts{}
}

// Run fetches the Credential Offer referenced by the credential offer uri
// at o.Index in "show offers"' listing against o.Issuer — or the
// only one held, when 0 — replacing that uri with the fetched offer in the
// holding user's wallet, and prints it.
func (o *OfferGetOpts) Run() error {
	w, err := holder.NewWallet(o.Issuer, "")
	if err != nil {
		return err
	}

	username, offer, err := w.GetOffer(o.Index)
	if err != nil {
		return err
	}

	iss := w.Issuer().Alias
	co.InfoF("Fetched credential offer for %q with issuer %q\n", username, iss)
	return printJSON(offer)
}

// NewOfferGetCmd builds the offer get command.
func NewOfferGetCmd() *cobra.Command {
	opts := NewOfferGetOpts()
	cmd := &cobra.Command{
		Use:   "get [index]",
		Short: "Fetch a credential offer from a received credential offer uri",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				n, err := strconv.Atoi(args[0])
				if err != nil || n < 1 {
					return fmt.Errorf("invalid credential offer uri index %q", args[0])
				}
				opts.Index = n
			}
			return opts.Run()
		},
		ValidArgsFunction: completeCredentialOfferURI,
	}
	bindRootOpts(cmd, &opts.RootOpts)
	return cmd
}
