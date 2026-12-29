# Fixed bytes of package artifact/jsonl

`jsonl.json` (for `../../fixed_bytes_test.go`) is generated strictly from the
released `go/v0.19.0` tag (`f8e65cd4fd121cf7c3b2c1b417537cefc3517363`), not from
`main`, using the standalone generator in `../genfixed/main.go`:

```sh
mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
mkdir -p /tmp/ce-v0190/go/artifact/jsonl/testdata/genfixed
cp go/artifact/jsonl/testdata/genfixed/main.go /tmp/ce-v0190/go/artifact/jsonl/testdata/genfixed/main.go
(cd /tmp/ce-v0190/go && go run ./artifact/jsonl/testdata/genfixed "$PWD/artifact/jsonl/testdata/fixedbytes-out")
cp /tmp/ce-v0190/go/artifact/jsonl/testdata/fixedbytes-out/jsonl.json go/artifact/jsonl/testdata/fixedbytes/jsonl.json
```

`jsonl-indexed-recovery.json` (for `../../fixed_bytes_indexed_recovery_test.go`)
holds `main`'s result after PR #1532 (`f4104101`), which added `.lock` and
`.lock-journal` sidecar refusals to `jsonl.NewIndexed` and changed damaged
derived-index recovery (on `go/v0.19.0`, `NewIndexed` allowed `.lock` /
`.lock-journal` and damaged `lines` offsets failed instead of rebuilding). It is
not written by `../genfixed/main.go`.

`fixed_bytes_test.go` and `fixed_bytes_indexed_recovery_test.go` only read these
expected files; they never write them. All keys are synthetic test-only keys; no
real keys and no settlement preimages are stored here.
