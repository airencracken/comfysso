// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/airencracken/comfylib/password"
	"golang.org/x/crypto/bcrypt"
)

var appNames = map[string]string{
	"overlook": "Overlook", "folkweave": "Folkweave", "tidings": "Tidings",
	"imvault": "Imvault", "witmoot": "Witmoot", "songstead": "Songstead",
}

type identity struct {
	Email    string `json:"email"`
	Username string `json:"username"`
	Hash     string `json:"hash"`
	ID       string `json:"userID"`
}

type client struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Secret       string   `json:"secret"`
	RedirectURIs []string `json:"redirectURIs"`
}

var hostName = regexp.MustCompile(`^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*\.?$`)
var userName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

func isLoopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return strings.EqualFold(host, "localhost") || err == nil && ip.Unmap().IsLoopback()
}

func validPort(s string) bool {
	port, err := strconv.Atoi(s)
	return err == nil && port > 0 && port <= 65535 && strconv.Itoa(port) == s
}

func origin(raw string) (string, error) {
	invalid := errors.New("use an HTTPS origin without credentials, path, or query, or HTTP on loopback")
	if strings.ContainsAny(raw, "?#%\\") || strings.ContainsFunc(raw, func(c rune) bool { return c < 33 || c > 126 }) {
		return "", invalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Hostname() == "" || u.Path != "" && u.Path != "/" {
		return "", invalid
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return "", invalid
	}
	if _, err := netip.ParseAddr(u.Hostname()); err != nil && (len(u.Hostname()) > 254 || !hostName.MatchString(u.Hostname())) {
		return "", invalid
	}
	if port := u.Port(); strings.HasSuffix(u.Host, ":") || port != "" && !validPort(port) {
		return "", invalid
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

func makeClients(apps []string) ([]client, error) {
	clients, err := clientRoutes(apps)
	if err != nil {
		return nil, err
	}
	for i := range clients {
		clients[i].Secret = rand.Text()
	}
	return clients, nil
}

func clientRoutes(apps []string) ([]client, error) {
	if len(apps) == 0 {
		return nil, errors.New("provide at least one --app name=https://host")
	}
	clients := make([]client, 0, len(apps))
	seen := make(map[string]bool)
	addresses := make(map[string]string)
	for _, app := range apps {
		id, raw, _ := strings.Cut(app, "=")
		name := appNames[id]
		if name == "" || seen[id] {
			return nil, errors.New("choose a unique Comfyware app for each --app option")
		}
		base, err := origin(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		key := strings.TrimSuffix(base, ":443")
		if strings.HasPrefix(base, "http://") {
			key = strings.TrimSuffix(base, ":80")
		}
		if other := addresses[key]; other != "" {
			return nil, fmt.Errorf("%s and %s need different callback addresses", other, id)
		}
		addresses[key] = id
		seen[id] = true
		clients = append(clients, client{id, name, "", []string{base + "/auth/shared/callback"}})
	}
	return clients, nil
}

func makeIdentity(name, rawEmail, secret string) (identity, error) {
	email, err := mail.ParseAddress(rawEmail)
	if !userName.MatchString(name) || err != nil || email.Address != rawEmail || email.Name != "" {
		return identity{}, errors.New("provide a lowercase username and an email address")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), 12)
	if err != nil {
		return identity{}, err
	}
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return identity{strings.ToLower(email.Address), name, string(hash), fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])}, nil
}

func dexConfig(issuer, address, factor string, user identity, clients []client) map[string]any {
	var key [24]byte
	rand.Read(key[:])
	config := map[string]any{
		"issuer":   issuer,
		"storage":  map[string]any{"type": "sqlite3", "config": map[string]string{"file": "dex.db"}},
		"web":      map[string]any{"http": address},
		"frontend": map[string]string{"issuer": "ComfySSO"},
		"oauth2": map[string]any{
			"responseTypes": []string{"code"}, "skipApprovalScreen": true,
			"pkce": map[string]any{"enforce": true, "codeChallengeMethodsSupported": []string{"S256"}},
		},
		"sessions": map[string]string{
			"cookieName": "comfysso_session", "cookieEncryptionKey": base64.RawURLEncoding.EncodeToString(key[:]),
			"ssoSharedWithDefault": "all", "absoluteLifetime": "12h", "validIfNotUsedFor": "1h",
		},
		"enablePasswordDB": true,
		"staticPasswords":  []identity{user},
		"staticClients":    clients,
	}
	if factor != "none" {
		authenticator := map[string]any{"id": factor}
		if factor == "totp" {
			authenticator["type"] = "TOTP"
			authenticator["config"] = map[string]string{"issuer": "ComfySSO"}
		} else {
			authenticator["type"] = "WebAuthn"
			authenticator["config"] = map[string]string{"rpDisplayName": "ComfySSO", "userVerification": "required"}
		}
		config["mfa"] = map[string]any{"authenticators": []any{authenticator}, "defaultMFAChain": []string{factor}}
	}
	return config
}

func writeState(path, issuer string, config map[string]any, clients []client) (err error) {
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	if err = os.Mkdir(path, 0700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(path))
		}
	}()
	if err = os.WriteFile(filepath.Join(path, "dex.json"), append(data, '\n'), 0600); err != nil {
		return err
	}
	for _, client := range clients {
		prefix := strings.ToUpper(client.ID)
		base := strings.TrimSuffix(client.RedirectURIs[0], "/auth/shared/callback")
		settings := fmt.Sprintf("%s_BASE_URL=%s\n%s_SHARED_ISSUER=%s\n%s_SHARED_CLIENT_ID=%s\n%s_SHARED_CLIENT_SECRET=%s\n",
			prefix, base, prefix, issuer, prefix, client.ID, prefix, client.Secret)
		if err = os.WriteFile(filepath.Join(path, client.ID+".env"), []byte(settings), 0600); err != nil {
			return err
		}
	}
	return nil
}

var version = "0.2.0"

func run(args []string, in io.Reader, out, stderr io.Writer) error {
	if len(args) == 1 && args[0] == "--version" {
		_, err := fmt.Fprintln(out, version)
		return err
	}
	if len(args) > 0 && args[0] == "plan" {
		return plan(args[1:], out, stderr)
	}
	if len(args) > 0 && args[0] == "doctor" {
		return doctor(args[1:], out, stderr)
	}
	if len(args) == 0 || args[0] != "init" && args[0] != "user" {
		return errors.New("use comfysso plan -h to preview app links, comfysso init -h to set up the issuer or comfysso user -h to add a user, or comfysso doctor -h to check setup")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	source := password.Flags(flags)
	username := flags.String("username", "owner", "local ComfySSO username")
	email := flags.String("email", "", "email used at sign-in")
	if args[0] == "user" {
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("unexpected positional argument")
		}
		secret, err := source.Read(in, stderr)
		if err != nil {
			return err
		}
		user, err := makeIdentity(*username, *email, secret)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(user)
	}
	issuerFlag := flags.String("issuer", "", "public issuer origin")
	address := flags.String("listen", "127.0.0.1:5556", "loopback listen address")
	state := flags.String("output", "comfysso-data", "directory to create for private configuration and state")
	factor := flags.String("second-factor", "none", "require none, totp, or webauthn")
	var apps []string
	flags.Func("app", "client name=https://host (repeat for each app)", func(s string) error {
		apps = append(apps, s)
		return nil
	})
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	issuer, err := origin(*issuerFlag)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(*address)
	if err != nil || !isLoopback(host) || !validPort(port) {
		return errors.New("set --listen to a loopback address and port")
	}
	if flags.NArg() != 0 || *factor != "none" && *factor != "totp" && *factor != "webauthn" {
		return errors.New("choose none, totp, or webauthn for --second-factor")
	}
	clients, err := makeClients(apps)
	if err != nil {
		return err
	}
	secret, err := source.Read(in, stderr)
	if err != nil {
		return err
	}
	user, err := makeIdentity(*username, *email, secret)
	if err != nil {
		return err
	}
	if err := writeState(*state, issuer, dexConfig(issuer, *address, *factor, user, clients), clients); err != nil {
		return err
	}
	fmt.Fprintln(out, "Created private issuer and app configuration in", *state)
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "comfysso:", err)
		os.Exit(1)
	}
}
