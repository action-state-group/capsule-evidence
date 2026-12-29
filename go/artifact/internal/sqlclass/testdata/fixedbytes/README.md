# Fixed bytes of package artifact/internal/sqlclass

Expected output files for `../../fixed_bytes_test.go` are generated strictly from
the released `go/v0.19.0` tag (`f8e65cd4fd121cf7c3b2c1b417537cefc3517363`), not
from `main`, using the standalone generator in `../genfixed/main.go`:

```sh
mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
mkdir -p /tmp/ce-v0190/go/artifact/internal/sqlclass/testdata/genfixed
cp go/artifact/internal/sqlclass/testdata/genfixed/main.go /tmp/ce-v0190/go/artifact/internal/sqlclass/testdata/genfixed/main.go
(cd /tmp/ce-v0190/go && go run ./artifact/internal/sqlclass/testdata/genfixed "$PWD/artifact/internal/sqlclass/testdata/fixedbytes-out")
cp /tmp/ce-v0190/go/artifact/internal/sqlclass/testdata/fixedbytes-out/*.json go/artifact/internal/sqlclass/testdata/fixedbytes/
```

`fixed_bytes_test.go` only reads these expected files; it never writes them.
