// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The data element and loader of two pages of one bundle, verbatim as the
// viewer's emitter wrote them (actionstate report/viewer/go at 717a8132,
// EmitEvidenceGraphHTMLWithOptions, Options.Pack false and true).
const (
	viewerPlainElements = `<script type="application/json">{"bundle_kind":"evidence-bundle/v2","bundle_version":"2","checkpoint":{"cose":"0oRYXqQBJwN4H2FwcGxpY2F0aW9uL2NsbC1jaGVja3BvaW50K2Nib3IEWCAwkIR5_fYuD8eYN0_hXTFTPRePsxmOIBo4U9X_MEQ4lw-iAWh0ZXN0LWxvZwJodGVzdC1sb2egWIymZGtpbmRuY2xsLWNoZWNrcG9pbnRobG9nX3NpemUBaWlzc3VlZF9hdHgYMjAyNi0xMi0yM1QxNDo0ODoyNi40OTRaaXByZXZfc2l6ZQBqY29tbWl0bWVudFggJnQAPdr4KTZXfgrqB9BunI6Xzedsf5FPteTC4JA_7GRvcHJldl9jb21taXRtZW50QFhADCunkad3NvI9_e79PqEA5pfyXql5h5pFNp5wnjr4PogEBi2_HhwZfp2Fp-oTtE4SfmQe0NzcYmvy10KhyAHHCQ","key_id":"30908479fdf62e0fc798374fe15d31533d178fb3198e201a3853d5ff30443897","log_id":"test-log","mmr_size":1,"prev_root":"","prev_size":0,"root":"2674003ddaf82936577e0aea07d06e9c8e97cde76c7f914fb5e4c2e0903fec64","timestamp":"2026-12-23T14:48:26.494Z"},"completeness":{"closure_depth":2,"missing":[],"payloads_mode":"selected","records_mode":"complete","suppressed_fields":[]},"completeness_certificate":{"body_digests":["46bf3014771fff9257a90f76290d83da7b90c55a7135d5605847d1c0980b9846"],"first_seq":1,"last_seq":1,"log_id":"test-log","memberships":{"46bf3014771fff9257a90f76290d83da7b90c55a7135d5605847d1c0980b9846":{"inclusion_proof":{"kind":"inclusion","leaf_index":0,"peaks_left":[],"peaks_right":[],"size":1,"v":1,"witness":[]},"log_coordinates":{"leaf_index":0,"log_id":"test-log","seq":1}}},"range_proof":{"from_index":0,"from_seq":1,"size":1,"to_index":0,"to_seq":1,"witness":[]},"range_root":"2674003ddaf82936577e0aea07d06e9c8e97cde76c7f914fb5e4c2e0903fec64"},"records":[{"action_id":"test-action","action_type":"fyi","assurance":{"attestation_mode":"self_attested","effect_mode":"not_applicable","ledger_mode":"standalone"},"canonicalization_id":"jcs","capsule_id":"46bf3014771fff9257a90f76290d83da7b90c55a7135d5605847d1c0980b9846","developer":"test-developer","format_version":"4","key_id":"30908479fdf62e0fc798374fe15d31533d178fb3198e201a3853d5ff30443897","model_attestation":{"compute_attestation":{"agent_input_digest":"015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862","agent_output_digest":"4062edaf750fb8074e7e83e0c9028c94e32468a8b6f1614774328ef045150f93"}},"operator":"test-operator","signature":"d284584ca30378236170706c69636174696f6e2f6167656e742d616374696f6e2d63617073756c652d696404582030908479fdf62e0fc798374fe15d31533d178fb3198e201a3853d5ff304438970127a0582046bf3014771fff9257a90f76290d83da7b90c55a7135d5605847d1c0980b984658402279916dc0017cfbd36e09a311067a03c3f77c6d30e5aeff8170ee5fbf6ab181915d9a6b5d5c1f99bc7443a91414c433daf18a3cedb1cc02e89cd8ac92b87a00","spec_version":"draft-mih-scitt-agent-action-capsule-05","timestamp":"2026-09-08T00:00:00Z"}],"root":"46bf3014771fff9257a90f76290d83da7b90c55a7135d5605847d1c0980b9846","verification":{"checks":["graph_closure","interval_coverage","per_record_membership"],"producer":"capsulectl"}}</script>
    <!-- prettier-ignore -->
    <script>window.__BUNDLE__ = JSON.parse(document.currentScript.previousElementSibling.textContent);</script>`
	viewerPackedElements = `<script type="application/x-aac-bundle-deflate">rFZtU9u6Ev4v+uzcq3dZ+QaU8HLaFLicJuRMxyNLq8RgW8ZWAqHDf79jJwROp9/aGYaJnpU2+/LsPvmB8nXtSsgeitqhMYJN4aC2MNrB/91QlLxd2UDbFaFGY9SDdgX2oQlFHdH4B7KhAzRGONzczR+vjy+fpvycTp7s2XNzRyfYzPT6M512+Qm5N2ff7g073piZwH/RaZGzi9PZydHTw8WNyPzd+lMKd1Ocrea3k9urG7jqnquvF8eB/63n2ZfTa14+jYqj2Qov5lP8efa8WTxdBnf27cWdkC6nsJxdbKvFWWzy6mZ9R5+7z7NpWMymrT3TTV7fhPxM13M2baD6+9jMyhfLvpWLiV658+Xdl/uj7bTAz18KvP1Crp+nnwL++ilspwXHX29vjJkfbxfzhbe0lIvr48c7qmM+K3E++7Z2k+Xysr4+unIt/+t2MffL9vFYH6/rCzl/Add5MbmKcHvCL48ydXazseeXpSv1fU5JNPObuJgJfD1ZHX06WdcPxrHp5kJnoPTV4+mRaPx2/liKlWgm00Y81fctvwrL0+OCZuerp4Vv6KQZhdt4yv/nq2vA0xd7V222BP+12h6dn59cowQ9wDYr+iYzrHHKlfbOSwrYW6VTprgHIhwjgjFHVOpzRnQKFBPDUsGc8J5hzlmqFUpQGZY7XxG6OCrDEiWoqtqsK14AjUmCmhY2WRtCRGOE9sedESdoj1OpOMbMOeNTqpkUSgE2YLByWIK2KWhlHShpldeE+1wAtxSwxsyDlRwlKBYVdNFUTe8OUzkidETZLeFjno6p/A/XfIFeE2RD1ZQQoYauG/hahm7dQuagiSs0pgmqiq4r6iUa//M9QY3ZlsG4LquC63ndQQk2gkMJasGG9t3y5hglqFs3TQtdBy7zBZSu63399N2ZhTYWvrAmQh9HHtw2c8USuthfR1zmnmHClSLee02FMhp7JanGLmXOqFxjK4RRhAknJBYpV45YrFOc65RL9D1Bvmi7mHXwODSiNB8Pv2obVDm03apohsr8dgTjH6iobbnud0XWtCH4Htrvl4Ol5xAYnxW1g+eBFA2Yhy4rwcd9D4ZzWyxXe+DArc3w/6mIu24ORe4zsyG0rqhNhCGTn/z/KvddXV5fXxPUmnoJ7/H6NlQfHg/HtyoeAonhw5UYDhf+HdrO85/i/OuBgmj8zw9kbOzr/J7YDkDJmyVum56nflv0WNetW1PbgXsm9g/McOud5z7b4QPZwXuw8c1ah5iZpikLa/IShg66JbSHx9HUzpShhmHiTB3qwpqyeDHvId7brtcO03TrEnbQbxMuQQ42UIYG2rcivAMJ8qGtTPygXvwP78I+/TL7UM2dIFbNOsLPsFlCHbOibtZxP/a9ahJhcqe8sFYoQ53TPFdCY4+5cSlOOVVMYwHAGFhhIQcDklIljVY+lb0a7/yGdfyXY44lBWe8EtjnKVYcFKQMsNWYplZzYJTL1KS59ET2HeCMpuAxF0RgrxnqB6Mvo4nhUNvDuR+EZW3iuu2772jKRcqtYZiplDJJFFZYWqll/5lLLb0E6iWRSgoJilMniWQHi5O7N0wJaaWgTmrJMRcpxb/bJEyoMrj39LtkEynHlCqtiXQWY6Kszx2TgLVhhGCpDGaWeaWsdAyDMOB9ShQGED730uQkJZoIp43MhROWeK1zqzhnRhNOuOWMOeNJapgFlxNrMYVUW5caq2meKoNxX/gG7AdGu9b4OKqK1aizRYyjgQ37TTDaD9sIi1/pJdYjnN5iPB7+Fuj1+0Ge/8BgbqDdid3bVPQ/GgehW7amWWV7GUYJKuoI7caUmQ0baM2yxxpos92uy95Fqle4pg1ubYdx32dnY4leX/8/AA==</script>
    <!-- prettier-ignore -->
    <script>window.__BUNDLE_READY__ = (async function (el) { if (!el || el.tagName !== "SCRIPT" || el.type !== "application/x-aac-bundle-deflate" || el.textContent.length > 134217728) throw new Error("no packed bundle"); var b = atob(el.textContent.trim()), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); var r = new Blob([a]).stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader(), n = 0, c = []; for (;;) { var x = await r.read(); if (x.done) break; n += x.value.length; if (n > 67108864) { await r.cancel(); throw new Error("packed bundle is over 64 MiB"); } c.push(x.value); } return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await new Blob(c).arrayBuffer())); })(document.currentScript.previousElementSibling);</script>`
)

func viewerPage(elements string) string {
	return "<!doctype html><html><body><div id=\"app\"></div>\n" + elements + "\n</body></html>"
}

func packBlock(t *testing.T, data []byte) string {
	t.Helper()
	var packed bytes.Buffer
	w, err := flate.NewWriter(&packed, flate.BestSpeed)
	require.NoError(t, err)
	_, err = w.Write(data)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return base64.StdEncoding.EncodeToString(packed.Bytes())
}

func packedElement(block string) string {
	return `<script type="application/x-aac-bundle-deflate">` + block + `</script>`
}

func verifyPage(t *testing.T, page string) (map[string]interface{}, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.html")
	require.NoError(t, os.WriteFile(path, []byte(page), 0o600))
	return verifyBundleOutput(t, path)
}

func requireSameVerification(t *testing.T, plain, packed string) {
	t.Helper()
	want, wantErr := verifyPage(t, plain)
	got, gotErr := verifyPage(t, packed)
	require.NotEmpty(t, want["bundle_digest"])
	assert.Equal(t, want, got)
	assert.Equal(t, wantErr, gotErr)
}

func TestVerifyBundleReadsAViewerPackedPageAsItsUnpackedPage(t *testing.T) {
	requireSameVerification(t, viewerPage(viewerPlainElements), viewerPage(viewerPackedElements))
}

func TestVerifyBundleReadsAPackedProducedBundle(t *testing.T) {
	for name, edit := range map[string]func(map[string]interface{}){
		"as produced":     nil,
		"a failed bundle": func(b map[string]interface{}) { b["records"] = []interface{}{} },
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(producedBundle(t, edit))
			require.NoError(t, err)
			var escaped bytes.Buffer
			json.HTMLEscape(&escaped, raw)
			requireSameVerification(t, string(bundlePage(escaped.String())),
				viewerPage(packedElement(packBlock(t, raw))))
		})
	}
}

func TestReceiptBundleJSONRefusesABadPackedBlock(t *testing.T) {
	bundle := []byte(`{"bundle_kind":"evidence-bundle/v2","note":"` + strings.Repeat("abc ", 200) + `"}`)
	good := packBlock(t, bundle)
	compressed, err := base64.StdEncoding.DecodeString(good)
	require.NoError(t, err)
	b64 := base64.StdEncoding.EncodeToString
	over := bytes.Repeat([]byte{' '}, maxPackedBundleBytes+1)
	for name, c := range map[string]struct{ block, want string }{
		"not base64":      {"%%%%", "not base64"},
		"empty":           {"", "truncated"},
		"not deflate":     {b64([]byte{0xff, 0xff, 0xff}), "cannot be read"},
		"truncated":       {b64(compressed[:len(compressed)-4]), "truncated"},
		"trailing data":   {b64(append(bytes.Clone(compressed), 0)), "data after"},
		"over 64 MiB":     {packBlock(t, over), "inflates to over 64 MiB"},
		"over in text":    {strings.Repeat("A", 2*maxPackedBundleBytes+1), "MiB of text"},
		"not UTF-8":       {packBlock(t, []byte("{\"a\":\"\xff\"}")), "it is not UTF-8, or it starts with a byte order mark"},
		"byte order mark": {packBlock(t, []byte("\ufeff{}")), "byte order mark"},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok, err := receiptBundleJSON([]byte(viewerPage(packedElement(c.block))))
			assert.False(t, ok)
			assert.Nil(t, got)
			require.ErrorIs(t, err, ErrInput)
			assert.ErrorContains(t, err, c.want)
		})
	}
	t.Run("exactly 64 MiB is read", func(t *testing.T) {
		got, ok, err := receiptBundleJSON([]byte(viewerPage(packedElement(packBlock(t, over[1:])))))
		require.NoError(t, err)
		require.True(t, ok)
		assert.Len(t, got, maxPackedBundleBytes)
	})
}

func TestReceiptBundleJSONReadsOneDataElementHoweverItIsWritten(t *testing.T) {
	plain := `<script type="application/json">{"a":1}</script>`
	packed := packedElement(packBlock(t, []byte(`{"b":2}`)))
	for name, elements := range map[string]string{
		"two packed":          packed + packed,
		"plain then packed":   plain + packed,
		"packed then plain":   packed + plain,
		"a single-quoted tag": plain + strings.Replace(packed, `type="application/x-aac-bundle-deflate"`, `type='application/x-aac-bundle-deflate'`, 1),
		"an upper-case tag":   packed + `<SCRIPT TYPE=APPLICATION/JSON>{"c":3}</SCRIPT>`,
		"a tag with an id":    plain + `<script id="x" type="application/json">{"c":3}</script>`,
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			_, ok, err := receiptBundleJSON([]byte(viewerPage(elements)))
			assert.False(t, ok)
			assert.ErrorContains(t, err, "more than one bundle element")
		})
	}
	t.Run("a tag in a comment, a template or a script is not an element", func(t *testing.T) {
		page := viewerPage(`<!-- ` + plain + ` --><template>` + plain + `</template><script>var s = '<script type="application/json">';</script>` + packed)
		got, ok, err := receiptBundleJSON([]byte(page))
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, `{"b":2}`, string(got))
	})
	t.Run("a packed element that is never closed", func(t *testing.T) {
		_, ok, err := receiptBundleJSON([]byte("<!doctype html>\r\n" + `<script type="application/x-aac-bundle-deflate">` + "\r\nAAAA\r\n"))
		assert.False(t, ok)
		assert.ErrorContains(t, err, "never closed")
	})
}

func TestReceiptBundleJSONReadsThePageToItsEnd(t *testing.T) {
	block := packBlock(t, []byte(`{"b":2}`))
	open := `<!doctype html><script type="application/x-aac-bundle-deflate">` + block
	plain := `<script type="application/json">{"a":1}</script>`
	for name, c := range map[string]struct{ page, want string }{
		"unclosed, ending in a carriage return":  {open + "\r", "never closed"},
		"unclosed, ending in part of an end tag": {open + "</scr", "never closed"},
		// The parser drops everything after a template inside SVG, the
		// second element included.
		"markup the parser gives up on":                 {viewerPage(plain + `<svg><foreignObject><template></template></foreignObject></svg>` + packedElement(block)), "cannot be read to its end"},
		"the gave-up page carrying a marker of its own": {viewerPage(`<br data-capsulectl-page-end>` + plain + `<svg><foreignObject><template></template></foreignObject></svg>` + packedElement(block)), "cannot be read to its end"},
		"cut short inside a later script":               {viewerPage(plain) + "<script>window.__BUNDLE__ = ", "cannot be read to its end"},
		"an unclosed comment":                           {viewerPage(plain) + "<!-- " + packedElement(block), "cannot be read to its end"},
	} {
		t.Run(name, func(t *testing.T) {
			_, ok, err := receiptBundleJSON([]byte(c.page))
			assert.False(t, ok)
			require.ErrorIs(t, err, ErrInput)
			assert.ErrorContains(t, err, c.want)
		})
	}
	t.Run("a bundle that says the marker's words is read", func(t *testing.T) {
		got, ok, err := receiptBundleJSON(bundlePage(`{"a":"data-capsulectl-page-end"}`))
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, `{"a":"data-capsulectl-page-end"}`, string(got))
	})
	t.Run("a closed element whose text the file also ends with is read", func(t *testing.T) {
		got, ok, err := receiptBundleJSON([]byte("<!doctype html>" + plain + `{"a":1}`))
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, `{"a":1}`, string(got))
	})
}

func TestVerifyBundleReadsAPageAfterAByteOrderMark(t *testing.T) {
	for name, elements := range map[string]string{"plain": viewerPlainElements, "packed": viewerPackedElements} {
		t.Run(name, func(t *testing.T) {
			requireSameVerification(t, viewerPage(viewerPlainElements), "\ufeff"+viewerPage(elements))
		})
	}
}
