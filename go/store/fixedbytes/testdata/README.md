# Fixed bytes of go/store bundle files

Expected output files for `../../fixed_bytes_bundle_test.go` (`bundle.go`,
`bundle_diff.go`, `bundle_foreign.go`, `bundle_producer.go`) are generated
strictly from the released `go/v0.19.0` tag
(`f8e65cd4fd121cf7c3b2c1b417537cefc3517363`), not from `main`, using the
standalone generator in `genfixed/main.go`:

```sh
mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
mkdir -p /tmp/ce-v0190/go/store/fixedbytes/testdata/genfixed
cp go/store/fixedbytes/testdata/genfixed/main.go /tmp/ce-v0190/go/store/fixedbytes/testdata/genfixed/main.go
(cd /tmp/ce-v0190/go && go run ./store/fixedbytes/testdata/genfixed "$PWD/store/fixedbytes/testdata-out")
cp /tmp/ce-v0190/go/store/fixedbytes/testdata-out/*.json go/store/fixedbytes/testdata/
```

`fixed_bytes_bundle_test.go` only reads these expected files; it never writes
them. All keys are synthetic test-only keys (plus the repo's existing
deterministic ML-DSA-65 interop fixtures); no real keys and no settlement
preimages are stored here.
