# stockreport

Prints the stock list for the morning stand-up, with the items that need reordering marked.

```bash
go run . -file testdata/stock.csv          # every item
go run . -file testdata/stock.csv -low     # only items at or below their reorder level
go test ./...
```

The input is the CSV export of the inventory sheet: `sku,name,qty,reorder_level`, with a header row.
Standard library only.
