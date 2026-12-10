// Command terraform-provider-oauthz is the oauthz Terraform provider.
package main

import (
	"context"
	"flag"
	"log"
	"os"

	"github.com/antsecco/oauthz/terraform/internal/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

// Seams for the test of main.
var (
	serve = providerserver.Serve
	fatal = log.Fatal
	argv  = func() []string { return os.Args[1:] }
)

func main() {
	flags := flag.NewFlagSet("terraform-provider-oauthz", flag.ContinueOnError)
	debug := flags.Bool("debug", false, "run with support for debuggers like delve")
	if err := flags.Parse(argv()); err != nil {
		fatal(err)
		return
	}
	err := serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/antsecco/oauthz",
		Debug:   *debug,
	})
	if err != nil {
		fatal(err)
	}
}
