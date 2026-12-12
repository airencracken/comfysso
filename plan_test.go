// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/airencracken/comfylib/suite"
)

func TestPlanContract(t *testing.T) {
	var names []string
	for name := range appNames {
		names = append(names, name)
	}
	sort.Strings(names)
	for mask := 1; mask < 1<<len(names); mask++ {
		args := []string{"plan", "-issuer", "https://id.example.org"}
		var want []suite.App
		for i, name := range names {
			if mask&(1<<i) != 0 {
				addr := "https://" + name + ".example.org"
				args = append(args, "-app", name+"="+addr)
				want = append(want, suite.App{ID: name, URL: addr})
			}
		}
		var b bytes.Buffer
		if err := run(args, nil, &b, io.Discard); err != nil {
			t.Fatal(err)
		}
		var p setupPlan
		dec := json.NewDecoder(&b)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil || !reflect.DeepEqual(p.Apps, want) || len(p.Callbacks) != len(want) || p.Issuer != "https://id.example.org" {
			t.Fatal(p, err)
		}
		for _, app := range want {
			if p.Callbacks[app.ID] != app.URL+"/auth/shared/callback" {
				t.Fatal("wrong callback", p)
			}
		}
		b.Reset()
		if err := run(append(args, "-apps-only"), nil, &b, io.Discard); err != nil {
			t.Fatal(err)
		}
		if got, err := suite.ParseApps(b.String()); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(got, err)
		}
	}
}

func TestPlanRejectsWholeBatch(t *testing.T) {
	for _, bad := range []string{
		"imvault=https://twice.example.org",
		"ignored=https://bad.example.org",
		"tidings=https://user:secret@example.org",
		"tidings=https://example.org/?token=secret",
		"tidings=javascript:bad",
		"tidings=https://IMAGES.example.org:443/",
		"tidings=https://" + strings.Repeat("a", 2048) + ".example.org",
	} {
		var out bytes.Buffer
		err := run([]string{"plan", "-issuer", "https://id.example.org", "-app", "imvault=https://images.example.org", "-app", bad}, nil, &out, io.Discard)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "secret") {
			t.Fatal("partial or invalid plan", out.String())
		}
	}
}
