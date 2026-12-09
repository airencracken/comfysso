// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDoctorChecksLiveRedirectAndInstalledSettings(t *testing.T) {
	const secret = "doctor-fixture-client-secret"
	var bad atomic.Bool
	var startCalls, followedCalls atomic.Int32
	var address string
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusOK)
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"issuer":%q}`, "http://"+r.Host)
		case callbackPath:
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
		case "/auth/shared/start":
			startCalls.Add(1)
			callback := address + callbackPath
			if bad.Load() {
				callback = "https://wrong.example" + callbackPath
			}
			q := url.Values{"client_id": {"overlook"}, "redirect_uri": {callback}, "state": {"private-state"}}
			http.Redirect(w, r, address+"/authorize?"+q.Encode(), http.StatusSeeOther)
		case "/authorize":
			followedCalls.Add(1)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(app.Close)
	address = app.URL
	directory := filepath.Join(t.TempDir(), "state")
	cl := client{ID: "overlook", Name: "Overlook", Secret: secret, RedirectURIs: []string{address + callbackPath}}
	if err := writeState(directory, address, map[string]any{"issuer": address, "staticClients": []client{cl}}, []client{cl}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	args := []string{"doctor", "-state", directory}
	if err := run(args, strings.NewReader(""), &out, io.Discard); err != nil || startCalls.Load() != 1 ||
		followedCalls.Load() != 0 || !strings.Contains(out.String(), "running sign-in redirect") {
		t.Fatalf("doctor could not confirm the fixture: %v\n%s", err, out.String())
	}
	bad.Store(true)
	out.Reset()
	if err := run(args, strings.NewReader(""), &out, io.Discard); err == nil || !strings.Contains(out.String(), "Set OVERLOOK_BASE_URL") {
		t.Fatalf("doctor did not explain the running callback mismatch: %v\n%s", err, out.String())
	}
	installed := filepath.Join(t.TempDir(), "overlook.conf")
	if err := os.WriteFile(installed, []byte("OVERLOOK_SHARED_CLIENT_SECRET='another-secret'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(installed)
	out.Reset()
	if err := run(append(args, "-offline", "-env", "overlook="+installed), strings.NewReader(""), &out, io.Discard); err == nil ||
		!strings.Contains(out.String(), "Set OVERLOOK_BASE_URL") || !strings.Contains(out.String(), "Make OVERLOOK_SHARED_CLIENT_SECRET match") ||
		startCalls.Load() != 2 {
		t.Fatalf("installed settings failed offline verification: %v\n%s", err, out.String())
	}
	after, _ := os.ReadFile(installed)
	for _, value := range []string{secret, "another-secret", "private-state", "https://wrong.example"} {
		if strings.Contains(out.String(), value) {
			t.Fatal("diagnostics revealed private or untrusted input")
		}
	}
	if !bytes.Equal(after, raw) {
		t.Fatal("doctor modified the configuration")
	}
}
