package main

import (
	"os"

	"github.com/tdiesler/nessus-oid4vc-go/pkg/cmd"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
)

func main() {

	co.InitLogging()

	if err := cmd.NewRootCmd().Execute(); err != nil {
		co.ErrorE(err)
		os.Exit(1)
	}
}
