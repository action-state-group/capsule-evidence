# Fixed bytes of package go/store/proofs

Expected output files for `../../fixed_bytes_test.go` (`proofs.go` and `read.go`)
are generated strictly from the released `go/v0.19.0` tag
(`f8e65cd4fd121cf7c3b2c1b417537cefc3517363`), not from `main`, using the
standalone generator in `../genfixed/main.go`:

```sh
mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
mkdir -p /tmp/ce-v0190/go/store/proofs/testdata/genfixed
cp go/store/proofs/testdata/genfixed/main.go /tmp/ce-v0190/go/store/proofs/testdata/genfixed/main.go
(cd /tmp/ce-v0190/go && go run ./store/proofs/testdata/genfixed "$PWD/store/proofs/testdata/fixedbytes-out")
cp /tmp/ce-v0190/go/store/proofs/testdata/fixedbytes-out/*.json go/store/proofs/testdata/fixedbytes/
```

`fixed_bytes_test.go` only reads these expected files; it never writes them.
All countersigning keys are synthetic test-only keys; stamps reuse the checked-in
AAC interop vectors in `../aac/`. No real keys and no settlement preimages are
stored here.
