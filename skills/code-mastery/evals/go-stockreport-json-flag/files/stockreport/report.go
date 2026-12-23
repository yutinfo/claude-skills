package main

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"text/tabwriter"
)

// Row is one item of the inventory sheet.
type Row struct {
	SKU          string
	Name         string
	Qty          int
	ReorderLevel int
}

// Low reports whether the item is at or below its reorder level.
func (r Row) Low() bool {
	return r.Qty <= r.ReorderLevel
}

func load(r io.Reader) ([]Row, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = 4
	header, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	if header[0] != "sku" || header[1] != "name" || header[2] != "qty" || header[3] != "reorder_level" {
		return nil, errors.New("unexpected header: want sku,name,qty,reorder_level")
	}
	var rows []Row
	for line := 2; ; line++ {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return rows, nil
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		qty, err := strconv.Atoi(rec[2])
		if err != nil || qty < 0 {
			return nil, fmt.Errorf("line %d: qty must be a whole number, zero or more", line)
		}
		level, err := strconv.Atoi(rec[3])
		if err != nil || level < 0 {
			return nil, fmt.Errorf("line %d: reorder_level must be a whole number, zero or more", line)
		}
		rows = append(rows, Row{SKU: rec[0], Name: rec[1], Qty: qty, ReorderLevel: level})
	}
}

func onlyLow(rows []Row) []Row {
	var low []Row
	for _, row := range rows {
		if row.Low() {
			low = append(low, row)
		}
	}
	return low
}

func render(w io.Writer, rows []Row) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SKU\tNAME\tQTY\tREORDER\tSTATUS")
	low := 0
	for _, row := range rows {
		status := "ok"
		if row.Low() {
			status = "LOW"
			low++
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\n", row.SKU, row.Name, row.Qty, row.ReorderLevel, status)
	}
	tw.Flush()
	fmt.Fprintf(w, "%d items, %d low\n", len(rows), low)
}
