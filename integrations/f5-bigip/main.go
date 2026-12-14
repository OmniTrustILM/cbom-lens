//go:build darwin || linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/OmniTrustILM/cbom-lens/integrations/f5-bigip/internal/f5"
	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

const usage = "Usage: cbom-lens-f5 --trigger deployment|scheduled --alias ALIAS --state-dir DIR --virtual /Partition/name [--virtual PATH] [--partition NAME] [--revision LABEL] [--ca-file PATH] [--version 1.6|1.7] [--cbom-lens PATH]"

type options struct {
	appliance f5.Config
	stateDir  string
	version   string
	lens      string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	exit := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(exit)
}

func run(ctx context.Context, args []string, output, diagnostic io.Writer) int {
	var opt options
	var trigger, alias, revision string
	flags := flag.NewFlagSet("cbom-lens-f5", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&trigger, "trigger", "", "existing deployment or scheduler trigger")
	flags.StringVar(&alias, "alias", "", "publishable appliance alias")
	flags.StringVar(&opt.stateDir, "state-dir", "", "private state directory shared by both triggers")
	flags.Func("virtual", "approved virtual server full path, repeatable", func(path string) error {
		opt.appliance.VirtualServers = append(opt.appliance.VirtualServers, path)
		return nil
	})
	flags.Func("partition", "additional permitted partition, repeatable", func(name string) error {
		opt.appliance.AdditionalPartitions = append(opt.appliance.AdditionalPartitions, name)
		return nil
	})
	flags.StringVar(&revision, "revision", "", "publishable source revision when known")
	flags.StringVar(&opt.appliance.CAFile, "ca-file", "", "PEM trust anchors for the management endpoint")
	flags.StringVar(&opt.version, "version", "1.7", "CycloneDX spec version")
	flags.StringVar(&opt.lens, "cbom-lens", "cbom-lens", "CBOM Lens executable")

	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(output, usage)
		return 0
	}
	opt.appliance.Alias = model.SourceID(alias)
	opt.appliance.Revision = model.SourceID(revision)
	if err != nil || flags.NArg() != 0 || opt.stateDir == "" || !opt.appliance.Alias.Valid() ||
		len(opt.appliance.VirtualServers) == 0 || (trigger != "deployment" && trigger != "scheduled") ||
		(opt.version != "1.6" && opt.version != "1.7") {
		_, _ = fmt.Fprintln(diagnostic, usage)
		return 2
	}
	opt.appliance.ManagementURL = os.Getenv("CBOM_F5_MANAGEMENT_URL")
	opt.appliance.Username = os.Getenv("CBOM_F5_USERNAME")
	opt.appliance.Password = os.Getenv("CBOM_F5_PASSWORD")

	outcome, err := updateCBOM(ctx, opt)
	if err != nil {
		_, _ = fmt.Fprintln(diagnostic, err)
		return 1
	}
	_, _ = fmt.Fprintln(output, outcome)
	return 0
}
