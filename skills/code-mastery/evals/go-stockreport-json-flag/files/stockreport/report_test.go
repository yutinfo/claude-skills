package main

import (
	"bytes"
	"strings"
	"testing"
)

const sample = "sku,name,qty,reorder_level\nA-1,Rice,42,20\nA-2,\"Milk, 400 ml\",0,24\n"

func TestLoad(t *testing.T) {
	rows, err := load(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[1].Name != "Milk, 400 ml" || rows[1].ReorderLevel != 24 {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}

func TestLoadRejectsBadQty(t *testing.T) {
	_, err := load(strings.NewReader("sku,name,qty,reorder_level\nA-1,Rice,many,20\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("want an error that names line 2, got %v", err)
	}
}

func TestRender(t *testing.T) {
	rows, _ := load(strings.NewReader(sample))
	var out bytes.Buffer
	render(&out, rows)
	want := "SKU  NAME          QTY  REORDER  STATUS\n" +
		"A-1  Rice          42   20       ok\n" +
		"A-2  Milk, 400 ml  0    24       LOW\n" +
		"2 items, 1 low\n"
	if out.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestRunNeedsFile(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(nil, &out, &errOut); code != 2 || out.Len() != 0 {
		t.Fatalf("code %d, stdout %q", code, out.String())
	}
}
