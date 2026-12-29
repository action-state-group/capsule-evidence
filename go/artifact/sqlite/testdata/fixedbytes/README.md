# Fixed bytes of package artifact/sqlite

`sqlite.json` (for `../../fixed_bytes_test.go`) is generated strictly from the
released `go/v0.19.0` tag (`f8e65cd4fd121cf7c3b2c1b417537cefc3517363`), not from
`main`, using the standalone generator in `../genfixed/main.go`:

```sh
mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
mkdir -p /tmp/ce-v0190/go/artifact/sqlite/testdata/genfixed
cp go/artifact/sqlite/testdata/genfixed/main.go /tmp/ce-v0190/go/artifact/sqlite/testdata/genfixed/main.go
(cd /tmp/ce-v0190/go && go run ./artifact/sqlite/testdata/genfixed "$PWD/artifact/sqlite/testdata/fixedbytes-out")
cp /tmp/ce-v0190/go/artifact/sqlite/testdata/fixedbytes-out/sqlite.json go/artifact/sqlite/testdata/fixedbytes/sqlite.json
```

`sqlite-lost-table.json` (for `../../fixed_bytes_lost_table_test.go`) holds
`main`'s result (PR #1518, `7ace2847`, added the lost-table refusal on purpose
after `go/v0.19.0`) and is not written by `../genfixed/main.go`.

`fixed_bytes_test.go` and `fixed_bytes_lost_table_test.go` only read these
expected files; they never write them. Uses embedded SQLite (`modernc.org/sqlite`);
no database server is required. All keys are synthetic test-only keys.
