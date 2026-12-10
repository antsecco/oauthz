package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

func TestMain_(t *testing.T) {
	if got := argv(); !slices.Equal(got, os.Args[1:]) {
		t.Fatalf("argv() = %v, want the process arguments", got)
	}
	saved := []any{serve, fatal, argv}
	t.Cleanup(func() {
		serve = saved[0].(func(context.Context, func() provider.Provider, providerserver.ServeOpts) error)
		fatal = saved[1].(func(...any))
		argv = saved[2].(func() []string)
	})
	var failed []any
	fatal = func(v ...any) { failed = append(failed, v...) }

	var opts providerserver.ServeOpts
	serve = func(_ context.Context, p func() provider.Provider, o providerserver.ServeOpts) error {
		opts = o
		var md provider.MetadataResponse
		p().Metadata(context.Background(), provider.MetadataRequest{}, &md)
		if md.TypeName != "oauthz" || md.Version != "dev" {
			t.Fatalf("metadata %+v", md)
		}
		return nil
	}
	argv = func() []string { return []string{"-debug"} }
	main()
	if opts.Address != "registry.terraform.io/antsecco/oauthz" || !opts.Debug || len(failed) != 0 {
		t.Fatalf("opts %+v, failed %v", opts, failed)
	}

	serve = func(context.Context, func() provider.Provider, providerserver.ServeOpts) error {
		return errors.New("no plugin client")
	}
	argv = func() []string { return nil }
	main()
	if len(failed) != 1 || failed[0].(error).Error() != "no plugin client" {
		t.Fatalf("failed %v", failed)
	}

	argv = func() []string { return []string{"-nope"} }
	main()
	if len(failed) != 2 {
		t.Fatalf("a bad flag did not fail: %v", failed)
	}
}
