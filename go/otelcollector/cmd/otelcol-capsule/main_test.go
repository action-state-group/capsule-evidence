// SPDX-License-Identifier: Apache-2.0

package main

import (
	"runtime/debug"
	"testing"
)

func TestVersion(t *testing.T) {
	built := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	checkout := func(modified string) *debug.BuildInfo {
		info := built("(devel)")
		info.Settings = []debug.BuildSetting{{Key: "vcs.revision", Value: "0123456789abcdef"}, {Key: "vcs.modified", Value: modified}}
		return info
	}
	for _, tc := range []struct {
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		{nil, false, "dev"},
		{built(""), true, "dev"},
		{built("(devel)"), true, "dev"},
		{built("v0.2.0"), true, "v0.2.0"},
		{checkout("false"), true, "dev-0123456789ab"},
		{checkout("true"), true, "dev-0123456789ab-dirty"},
	} {
		if got := version(tc.info, tc.ok); got != tc.want {
			t.Errorf("version(%+v, %v) = %q, want %q", tc.info, tc.ok, got, tc.want)
		}
	}
}
