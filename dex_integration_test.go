// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDexWithSQLite(t *testing.T) {
	binary := os.Getenv("COMFYSSO_DEX_BIN")
	if binary == "" {
		t.Skip("set COMFYSSO_DEX_BIN to test with the source-built issuer")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	for _, factor := range []string{"none", "totp", "webauthn"} {
		t.Run(factor, func(t *testing.T) {
			probe, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := probe.Addr().String()
			probe.Close()
			issuer := "http://" + address
			dir := filepath.Join(t.TempDir(), "issuer")
			args := []string{"init", "-output", dir, "-issuer", issuer, "-listen", address,
				"-app", "overlook=http://localhost:8086", "-email", "tester@example.test",
				"-second-factor", factor, "-password-stdin"}
			var output bytes.Buffer
			if err := run(args, strings.NewReader("fixture-only-password\n"), &output, &output); err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			dex := exec.CommandContext(t.Context(), binary, "serve", "dex.json")
			dex.Dir = dir
			dex.Env = append(os.Environ(), "DEX_SESSIONS_ENABLED=true")
			dex.Stdout, dex.Stderr = &logs, &logs
			if err := dex.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = dex.Process.Kill()
				_ = dex.Wait()
				if t.Failed() {
					t.Log(logs.String())
				}
			})
			httpClient := http.Client{Timeout: 250 * time.Millisecond}
			deadline := time.Now().Add(6 * time.Second)
			var result struct {
				Issuer        string
				Authorization string   `json:"authorization_endpoint"`
				PKCE          []string `json:"code_challenge_methods_supported"`
			}
			for time.Now().Before(deadline) && result.Issuer == "" {
				reply, err := httpClient.Get(issuer + "/.well-known/openid-configuration")
				if err != nil {
					time.Sleep(40 * time.Millisecond)
					continue
				}
				if err := json.NewDecoder(reply.Body).Decode(&result); err != nil {
					reply.Body.Close()
					t.Fatal(err)
				}
				reply.Body.Close()
				if reply.StatusCode != http.StatusOK {
					t.Fatalf("unexpected discovery HTTP %d", reply.StatusCode)
				}
			}
			if result.Issuer != issuer || result.Authorization != issuer+"/auth" || strings.Join(result.PKCE, ",") != "S256" {
				t.Fatalf("unexpected discovery contract %+v", result)
			}
			if info, err := os.Stat(filepath.Join(dir, "dex.db")); err != nil || !info.Mode().IsRegular() {
				t.Fatal("issuer did not create its SQLite database", err)
			}
		})
	}
}
