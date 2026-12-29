# Fixed bytes of package artifact/internal/index

Expected output files for `../../fixed_bytes_test.go` are generated strictly from
the released `go/v0.19.0` tag (`f8e65cd4fd121cf7c3b2c1b417537cefc3517363`), not
from `main`, using the standalone generator in `../genfixed/main.go`:

```sh
mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
mkdir -p /tmp/ce-v0190/go/artifact/internal/index/testdata/genfixed
cp go/artifact/internal/index/testdata/genfixed/main.go /tmp/ce-v0190/go/artifact/internal/index/testdata/genfixed/main.go
(cd /tmp/ce-v0190/go && go run ./artifact/internal/index/testdata/genfixed "$PWD/artifact/internal/index/testdata/fixedbytes-out")
cp /tmp/ce-v0190/go/artifact/internal/index/testdata/fixedbytes-out/*.json go/artifact/internal/index/testdata/fixedbytes/
```

`fixed_bytes_test.go` only reads these expected files; it never writes them.
