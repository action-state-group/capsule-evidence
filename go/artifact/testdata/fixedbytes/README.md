# Fixed bytes of package artifact

Expected output files for `../../fixed_bytes_test.go` are generated strictly from
the released `go/v0.19.0` tag (`f8e65cd4fd121cf7c3b2c1b417537cefc3517363`), not
from `main`, using the standalone generator in `../genfixed/main.go`:

```sh
mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
mkdir -p /tmp/ce-v0190/go/artifact/testdata/genfixed
cp go/artifact/testdata/genfixed/main.go /tmp/ce-v0190/go/artifact/testdata/genfixed/main.go
(cd /tmp/ce-v0190/go && go run ./artifact/testdata/genfixed "$PWD/artifact/testdata/fixedbytes-out")
cp /tmp/ce-v0190/go/artifact/testdata/fixedbytes-out/*.json go/artifact/testdata/fixedbytes/
```

`fixed_bytes_test.go` only reads these expected files; it never writes them.
All keys are synthetic test-only keys; no real keys and no settlement preimages
are stored here.
