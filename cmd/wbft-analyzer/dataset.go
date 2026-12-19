package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/0xmhha/wbft-analyzer/internal/ingest"
	"github.com/0xmhha/wbft-analyzer/internal/store"
)

func runDataset(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "delete" && args[0] != "adopt-inputs" && args[0] != "deletion") {
		fmt.Fprintln(stderr, "Usage: wbft-analyzer dataset delete|adopt-inputs|deletion --db DSN --network N --dataset N [--confirm-name NAME] [--with-children] [--inputs-dir DIR] [--webhook-allow NETS]")
		return exitUsage
	}
	operation := args[0]
	fs := flag.NewFlagSet("dataset "+operation, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dsn := fs.String("db", os.Getenv("WBFT_ANALYZER_DB"), "PostgreSQL DSN")
	network := fs.Int64("network", 0, "network ID")
	dataset := fs.Int64("dataset", 0, "dataset ID")
	confirm := fs.String("confirm-name", "", "exact dataset name required for deletion")
	children := fs.Bool("with-children", false, "delete a follow dataset together with its child datasets")
	directory := fs.String("inputs-dir", "", "private input root for verified adoption")
	webhookAllow := fs.String("webhook-allow", "", "networks beside public addresses that alert webhooks may reach after a deletion (comma-separated CIDR)")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *dsn == "" || *network < 1 || *dataset < 1 || operation == "delete" && (*confirm == "" || len(*confirm) > 256) || operation == "adopt-inputs" && *directory == "" {
		return exitUsage
	}
	allow, e := ingest.ParseNets(*webhookAllow)
	if e != nil {
		fmt.Fprintf(stderr, "wbft-analyzer dataset %s: --webhook-allow: %v\n", operation, e)
		return exitUsage
	}
	ctx := context.Background()
	s, e := store.Open(ctx, *dsn)
	if e != nil {
		fmt.Fprintln(stderr, e)
		return exitUnavailable
	}
	defer s.Close()
	if _, e = s.Migrate(ctx); e != nil {
		fmt.Fprintln(stderr, e)
		return exitInternal
	}
	switch operation {
	case "adopt-inputs":
		e = s.AdoptDatasetInputs(ctx, *network, *dataset, *directory)
		if e == nil {
			e = json.NewEncoder(stdout).Encode(map[string]any{"dataset_id": *dataset, "status": "adopted"})
		}
	case "delete":
		// Deleting a report's dataset can move the network's alert states;
		// their changes go to stderr, as "ingest reports" prints them.
		var out store.DatasetDeletion
		var alerts []ingest.Alert
		out, alerts, e = (&ingest.Reporter{Store: s, WebhookAllow: allow}).DeleteDataset(ctx, *network, *dataset, *confirm, *children)
		for _, a := range alerts {
			fmt.Fprintf(stderr, "alert rule %d (%s %s): %s -> %s, recent %g, baseline %g\n", a.Rule, a.Kind, a.Node, a.Before, a.State,
				a.Recent, a.Baseline)
			if a.WebhookError != "" {
				fmt.Fprintf(stderr, "webhook of rule %d failed: %s\n", a.Rule, a.WebhookError)
			}
		}
		if e == nil {
			e = json.NewEncoder(stdout).Encode(out)
		}
	case "deletion":
		var out store.DatasetDeletion
		out, e = s.DatasetDeletion(ctx, *network, *dataset)
		if e == nil {
			e = json.NewEncoder(stdout).Encode(out)
		}
	}
	if e != nil {
		fmt.Fprintln(stderr, e)
		if errors.Is(e, store.ErrDatasetChildren) {
			fmt.Fprintln(stderr, "--with-children deletes them with it")
		}
		return exitDataErr
	}
	return exitOK
}
