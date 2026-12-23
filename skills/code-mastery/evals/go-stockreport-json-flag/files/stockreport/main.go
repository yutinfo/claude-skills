package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stockreport", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "CSV file with the columns sku,name,qty,reorder_level")
	lowOnly := fs.Bool("low", false, "only items at or below their reorder level")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *file == "" {
		fmt.Fprintln(stderr, "stockreport: -file is required")
		return 2
	}

	f, err := os.Open(*file)
	if err != nil {
		fmt.Fprintf(stderr, "stockreport: %v\n", err)
		return 1
	}
	defer f.Close()

	rows, err := load(f)
	if err != nil {
		fmt.Fprintf(stderr, "stockreport: %v\n", err)
		return 1
	}
	if *lowOnly {
		rows = onlyLow(rows)
	}
	render(stdout, rows)
	return 0
}
