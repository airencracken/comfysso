// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const callbackPath = "/auth/shared/callback"

func doctor(args []string, out, stderr io.Writer) error {
	flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	state := flags.String("state", "comfysso-data", "directory containing dex.json and generated app settings")
	offline := flags.Bool("offline", false, "check settings without HTTP requests")
	envs := map[string]string{}
	flags.Func("env", "check an installed settings file, such as overlook=/etc/conf.d/overlook (repeatable)", func(value string) error {
		app, path, ok := strings.Cut(value, "=")
		if !ok || appNames[app] == "" || path == "" || envs[app] != "" {
			return errors.New("use a unique app=path for each --env")
		}
		envs[app] = path
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	raw, err := doctorFile(filepath.Join(*state, "dex.json"))
	if err != nil {
		return errors.New("could not read dex.json from the state directory")
	}
	var configuration struct {
		Issuer  string   `json:"issuer"`
		Clients []client `json:"staticClients"`
	}
	if json.Unmarshal(raw, &configuration) != nil || len(configuration.Clients) == 0 {
		return errors.New("dex.json must contain the issuer and at least one static client")
	}
	issuer, err := origin(configuration.Issuer)
	if err != nil || issuer != configuration.Issuer {
		return errors.New("set issuer in dex.json to its public origin")
	}
	check := &doctorChecks{out: out, http: &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if !*offline {
		check.discovery(issuer)
	}
	seen := map[string]bool{}
	for _, app := range configuration.Clients {
		name, known := appNames[app.ID]
		if !known || seen[app.ID] {
			check.report("Dex clients", "Use a unique Comfyware app ID for each client.")
			continue
		}
		seen[app.ID] = true
		if len(app.RedirectURIs) != 1 || !strings.HasSuffix(app.RedirectURIs[0], callbackPath) {
			check.report(name, "Register the app origin followed by "+callbackPath+" in dex.json.")
			continue
		}
		address, err := origin(strings.TrimSuffix(app.RedirectURIs[0], callbackPath))
		if err != nil || app.RedirectURIs[0] != address+callbackPath {
			check.report(name, "Correct the public origin in the Dex callback.")
			continue
		}
		path := envs[app.ID]
		if path == "" {
			path = filepath.Join(*state, app.ID+".env")
		}
		check.settings(app, name, path, issuer, address)
		if !*offline {
			check.app(name, address, issuer, app.ID)
		}
	}
	for app := range envs {
		if !seen[app] {
			check.report(appNames[app], "Add this app to the Dex client configuration.")
		}
	}
	if check.failed {
		return errors.New("some shared sign-in checks need attention")
	}
	return nil
}

type doctorChecks struct {
	out    io.Writer
	http   *http.Client
	failed bool
}

func (d *doctorChecks) report(subject, fix string) {
	if fix == "" {
		fmt.Fprintf(d.out, "OK   %s\n", subject)
		return
	}
	d.failed = true
	fmt.Fprintf(d.out, "FAIL %s  %s\n", subject, fix)
}

func doctorFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 256<<10 {
		return nil, errors.New("expected a regular configuration file under 256 KiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if err == nil && len(raw) > 256<<10 {
		err = errors.New("configuration file exceeds 256 KiB")
	}
	return raw, err
}

func (d *doctorChecks) settings(app client, name, path, issuer, address string) {
	raw, err := doctorFile(path)
	if err != nil {
		d.report(name+" settings", "Provide a readable settings file with --env "+app.ID+"=path.")
		return
	}
	prefix := strings.ToUpper(app.ID)
	expected := map[string]string{
		prefix + "_BASE_URL": address, prefix + "_SHARED_ISSUER": issuer,
		prefix + "_SHARED_CLIENT_ID": app.ID, prefix + "_SHARED_CLIENT_SECRET": app.Secret,
	}
	found := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "export ")
		key, value, _ := strings.Cut(line, "=")
		if _, known := expected[key]; !known {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if key == prefix+"_BASE_URL" || key == prefix+"_SHARED_ISSUER" {
			if normalized, err := origin(value); err == nil {
				value = normalized
			}
		}
		found[key] = value
	}
	for _, suffix := range []string{"_BASE_URL", "_SHARED_ISSUER", "_SHARED_CLIENT_ID", "_SHARED_CLIENT_SECRET"} {
		key := prefix + suffix
		switch {
		case found[key] == "":
			d.report(name+" settings", "Set "+key+" using the generated app settings.")
		case suffix == "_SHARED_CLIENT_SECRET" && strings.TrimSpace(app.Secret) == "":
			d.report(name+" settings", "Configure a client secret in Dex and the application settings.")
		case found[key] != expected[key]:
			d.report(name+" settings", "Make "+key+" match the Dex configuration.")
		default:
			d.report(name+" "+key, "")
		}
	}
}

func (d *doctorChecks) discovery(issuer string) {
	res, err := d.http.Get(issuer + "/.well-known/openid-configuration")
	if err != nil {
		d.report("Issuer discovery", "Check the issuer's DNS, certificate, and reverse proxy.")
		return
	}
	defer res.Body.Close()
	var discovery struct {
		Issuer string `json:"issuer"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&discovery) != nil {
		d.report("Issuer discovery", "Expose Dex's OpenID discovery endpoint at the configured issuer.")
		return
	}
	if discovery.Issuer != issuer {
		d.report("Issuer discovery", "Make the advertised issuer match dex.json.")
		return
	}
	d.report("Issuer discovery", "")
}

func (d *doctorChecks) app(name, address, issuer, clientID string) {
	for _, probe := range []struct{ path, label string }{
		{"/healthz", "health endpoint"}, {callbackPath, "callback route"},
	} {
		res, err := d.http.Get(address + probe.path)
		if err != nil {
			d.report(name+" "+probe.label, "Check the app service, DNS, certificate, and reverse proxy.")
			continue
		}
		res.Body.Close()
		switch {
		case probe.path == "/healthz" && res.StatusCode == http.StatusOK:
			d.report(name+" "+probe.label, "")
		case probe.path == callbackPath && res.StatusCode == http.StatusBadRequest && res.Header.Get("Cache-Control") == "no-store":
			d.report(name+" "+probe.label+" (rejected a callback without a sign-in)", "")
		default:
			d.report(name+" "+probe.label, fmt.Sprintf("Check the proxy and enable shared sign-in. The app returned HTTP %d.", res.StatusCode))
		}
	}
	res, err := d.http.Get(address + "/auth/shared/start")
	if err != nil {
		d.report(name+" running sign-in", "Check whether the app can reach the issuer discovery endpoint.")
		return
	}
	res.Body.Close()
	target, err := url.Parse(res.Header.Get("Location"))
	if err != nil || res.StatusCode != http.StatusSeeOther || target.Host == "" || target.User != nil {
		d.report(name+" running sign-in", "Enable shared sign-in and check whether the app can reach the issuer.")
		return
	}
	configured := target.Scheme + "://" + target.Host
	if configured != issuer || target.Query().Get("client_id") != clientID {
		d.report(name+" running sign-in", "Make the running app use the issuer and client ID in dex.json.")
		return
	}
	if target.Query().Get("redirect_uri") != address+callbackPath {
		d.report(name+" running sign-in", "Set "+strings.ToUpper(clientID)+"_BASE_URL to the app origin in dex.json, then restart the app.")
		return
	}
	d.report(name+" running sign-in redirect", "")
}
