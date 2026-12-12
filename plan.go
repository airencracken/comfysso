// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"

	"github.com/airencracken/comfylib/suite"
)

// A plan contains public addresses only. Never serialize a Dex client or
// read the operator's password, an existing config or the network.
type setupPlan struct {
	Issuer    string            `json:"issuer"`
	Apps      []suite.App       `json:"apps"`
	Callbacks map[string]string `json:"callbacks"`
}

func plan(args []string, out, stderr io.Writer) error {
	flags := flag.NewFlagSet("plan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	raw := flags.String("issuer", "", "public issuer origin")
	links := flags.Bool("apps-only", false, "print just the JSON array for the apps menu")
	var apps []string
	flags.Func("app", "client name=https://host (repeat for each app)", func(value string) error { apps = append(apps, value); return nil })
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	issuer, err := origin(*raw)
	if err != nil {
		return err
	}
	clients, err := clientRoutes(apps)
	if err != nil {
		return err
	}
	result := setupPlan{Issuer: issuer, Callbacks: map[string]string{}}
	for _, c := range clients {
		callback := c.RedirectURIs[0]
		result.Apps = append(result.Apps, suite.App{ID: c.ID, URL: strings.TrimSuffix(callback, "/auth/shared/callback")})
		result.Callbacks[c.ID] = callback
	}
	enc := json.NewEncoder(out)
	if *links {
		return enc.Encode(result.Apps)
	}
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
