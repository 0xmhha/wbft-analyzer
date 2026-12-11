package main

import (
	"fmt"
	"io"
)

const captureUsage = `Usage: wbft-analyzer capture state-witness|governance ...

Writes original sources of a running node to files that a later ingest reads.
Nothing is stored in a database.

Use "capture state-witness -h" for validator-state proofs and their manifest.
Use "capture governance -h" for a governance archive.
`

func runCapture(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "state-witness" {
		return runCaptureStateWitness(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "governance" {
		return runCaptureGovernance(args[1:], stdout, stderr)
	}
	fmt.Fprint(stderr, captureUsage)
	return exitUsage
}
