// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// packedElementType is the type of the data element of a packed report page:
// base64 of one raw-deflate (RFC 1951) stream of the bundle JSON.
const packedElementType = "application/x-aac-bundle-deflate"

// maxPackedBundleBytes bounds what a packed block may inflate to, the bound
// the page's own loader holds it to.
const maxPackedBundleBytes = 64 << 20

// inflatePackedBundle reads the text of a packed data element. It refuses
// what the page's loader refuses: bad base64, a damaged or truncated stream,
// bytes after the stream, a result over maxPackedBundleBytes, or one that is
// not UTF-8 without a byte order mark. Whether the bytes are JSON is left to
// the reader of an unpacked element's bytes, so both forms share it.
func inflatePackedBundle(text string) ([]byte, error) {
	refuse := func(why string) ([]byte, error) {
		return nil, InputError("--bundle is a page whose packed bundle " + why)
	}
	// Base64 of anything that deflates from the bound or less is shorter.
	if len(text) > 2*maxPackedBundleBytes {
		return refuse(fmt.Sprintf("is over %d MiB of text", 2*maxPackedBundleBytes>>20))
	}
	compressed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil {
		return refuse("is damaged: it is not base64")
	}
	source := bytes.NewReader(compressed)
	inflated, err := io.ReadAll(io.LimitReader(flate.NewReader(source), maxPackedBundleBytes+1))
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF):
		return refuse("is truncated: its compressed data ends early")
	case err != nil:
		return refuse("is damaged: its compressed data cannot be read")
	case len(inflated) > maxPackedBundleBytes:
		return refuse(fmt.Sprintf("is too large: it inflates to over %d MiB", maxPackedBundleBytes>>20))
	case source.Len() != 0:
		return refuse("has data after its compressed stream")
	case !utf8.Valid(inflated) || bytes.HasPrefix(inflated, []byte("\ufeff")):
		return refuse("is damaged: it is not UTF-8, or it starts with a byte order mark")
	}
	return inflated, nil
}
