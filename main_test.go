// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/quick"

	"golang.org/x/crypto/bcrypt"
)

func TestInstallerConfiguration(t *testing.T) {
	const issuer = "https://id.example.test"
	const secret = "native-issuer-fixture"
	target := filepath.Join(t.TempDir(), "identity")
	args := []string{"init", "-output", target, "-issuer", issuer, "-password-stdin", "-username", "owner", "-email", "owner@example.test"}
	for id := range appNames {
		args = append(args, "-app", id+"=https://"+id+".example.test")
	}
	var output bytes.Buffer
	if err := run(args, strings.NewReader(secret+"\n"), &output, &output); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(target, "dex.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Issuer           string
		Storage          struct{ Type string }
		Web              struct{ HTTP string }
		EnablePasswordDB bool
		Sessions         map[string]string
		OAuth2           struct {
			ResponseTypes []string
			PKCE          struct {
				Enforce                       bool
				CodeChallengeMethodsSupported []string
			}
		}
		StaticClients   []client
		StaticPasswords []identity
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Issuer != issuer || got.Storage.Type != "sqlite3" || got.Web.HTTP != "127.0.0.1:5556" ||
		!got.EnablePasswordDB || got.Sessions["ssoSharedWithDefault"] != "all" || len(got.Sessions["cookieEncryptionKey"]) != 32 ||
		strings.Join(got.OAuth2.ResponseTypes, ",") != "code" || !got.OAuth2.PKCE.Enforce ||
		strings.Join(got.OAuth2.PKCE.CodeChallengeMethodsSupported, ",") != "S256" {
		t.Fatal("unexpected Dex issuer contract")
	}
	if len(got.StaticPasswords) != 1 || got.StaticPasswords[0].ID == "" ||
		bcrypt.CompareHashAndPassword([]byte(got.StaticPasswords[0].Hash), []byte(secret)) != nil {
		t.Fatal("initial password did not use the configured bcrypt hash")
	}
	if len(got.StaticClients) != 6 || bytes.Contains(data, []byte(secret)) || strings.Contains(output.String(), secret) {
		t.Fatal("missing clients or exposed operator password")
	}
	secrets := map[string]bool{}
	for _, client := range got.StaticClients {
		base := "https://" + client.ID + ".example.test"
		if len(client.RedirectURIs) != 1 || client.RedirectURIs[0] != base+"/auth/shared/callback" ||
			len(client.Secret) < 26 || secrets[client.Secret] || strings.Contains(output.String(), client.Secret) {
			t.Fatal("invalid redirect or unsafe client secret")
		}
		secrets[client.Secret] = true
		file := filepath.Join(target, client.ID+".env")
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("client configuration must be private", err)
		}
		content, err := os.ReadFile(file)
		prefix := strings.ToUpper(client.ID)
		if err != nil || !strings.Contains(string(content), prefix+"_BASE_URL="+base+"\n") ||
			!strings.Contains(string(content), prefix+"_SHARED_ISSUER="+issuer+"\n") ||
			!strings.Contains(string(content), prefix+"_SHARED_CLIENT_ID="+client.ID+"\n") ||
			!strings.Contains(string(content), prefix+"_SHARED_CLIENT_SECRET="+client.Secret+"\n") {
			t.Fatal("client configuration did not match Dex", err)
		}
	}
	if err := run(args, strings.NewReader("different-fixture-secret\n"), &output, &output); !errors.Is(err, os.ErrExist) {
		t.Fatal("setup overwrote existing data", err)
	}
	after, err := os.ReadFile(filepath.Join(target, "dex.json"))
	if err != nil || !bytes.Equal(data, after) {
		t.Fatal("retry changed existing identity state", err)
	}
}

func TestSupportedSecondFactorsAndAppSelection(t *testing.T) {
	clients, err := makeClients([]string{"tidings=https://news.example.test"})
	if err != nil || len(clients) != 1 {
		t.Fatal("could not opt in to a single app", err)
	}
	for _, factor := range []string{"none", "totp", "webauthn"} {
		config := dexConfig("https://id.example.test", "127.0.0.1:5556", factor, identity{}, clients)
		if !config["enablePasswordDB"].(bool) {
			t.Fatal("local passwords were disabled")
		}
		mfa, configured := config["mfa"].(map[string]any)
		if configured != (factor != "none") || configured && strings.Join(mfa["defaultMFAChain"].([]string), ",") != factor {
			t.Fatal("unexpected second factor configuration", factor)
		}
	}
	if _, err := makeClients([]string{"overlook=https://example.test", "overlook=https://another.example.test"}); err == nil {
		t.Fatal("duplicate app accepted")
	}
}

func TestOriginRejectsUnsafeInput(t *testing.T) {
	for _, raw := range []string{
		"http://example.test", "https://person:secret@example.test", "https://example.test/path",
		"https://example.test?token=secret", "https://example.test#fragment", "https://example.test:0",
		"https://example.test:65536", "https://example.test\nX=Y", "https://example.test\\other",
		"https://[::1]other.test", "https://example.test/%2F", "ftp://example.test",
	} {
		if _, err := origin(raw); err == nil {
			t.Errorf("origin accepted %q", raw)
		}
	}
	if err := quick.Check(func(raw string) bool {
		value, err := origin(raw)
		if err != nil {
			return true
		}
		copy, err := origin(value)
		return err == nil && copy == value
	}, nil); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"https://ID.example.test/", "http://localhost:3030", "http://[::1]:5432"} {
		if _, err := origin(raw); err != nil {
			t.Errorf("valid origin rejected %q", raw)
		}
	}
}

func TestStateRollsBackFailedWrites(t *testing.T) {
	target := filepath.Join(t.TempDir(), "new-state")
	bad := []client{{ID: "bad/client", RedirectURIs: []string{"https://app.example.test/auth/shared/callback"}}}
	if err := writeState(target, "https://id.example.test", nil, bad); err == nil {
		t.Fatal("expected private client file creation to fail")
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial issuer state remained after a failure", err)
	}
}
