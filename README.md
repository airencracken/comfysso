# ComfySSO

Share one sign-in across Overlook, Folkweave, Tidings, Imvault, Witmoot, and Songstead. ComfySSO sets up [Dex](https://dexidp.io/) as your self-hosted OpenID Connect issuer. Dex uses a local SQLite database and a password. You can require TOTP or WebAuthn as a second factor when you set up the issuer.

Enable shared sign-in for whichever apps you choose. Each app keeps its own members, permissions, data, and local sign-in. Members connect their existing account once per app.

[Comfyware](https://comfyware.org/) · [Project page](https://comfyware.org/comfysso/) · [Help and bugs](https://github.com/airencracken/comfysso/issues) · [Sponsor on Ko-fi](https://ko-fi.com/airencracken)

Current release **[0.2.0](https://github.com/airencracken/comfysso/releases/tag/v0.2.0)** · [Release notes](docs/release-notes.md)


## Install

Use the [hosting guide](docs/deployment.md) for Linux archives, Gentoo packages, OpenRC, and systemd.

## Build from source

The installer is a Go command. Build Dex with Go 1.27 or newer and a C compiler for SQLite. Dex embeds its sign-in pages, so Node and a frontend build are unnecessary. The configuration and session settings below were tested with Dex v2.46.1. [Dex release](https://github.com/dexidp/dex/releases/tag/v2.46.1)

```sh
go build -o comfysso .
git clone --depth 1 --branch v2.46.1 https://github.com/dexidp/dex.git dex-source
(cd dex-source && CGO_ENABLED=1 go build -ldflags '-X main.version=v2.46.1' -o ../dex ./cmd/dex)
```

## Preview the connections

Run a local check before creating the issuer. Use the same issuer and app
addresses you plan to pass to `init`.

```sh
./comfysso plan -issuer https://id.example.org -app tidings=https://reader.example.org -app imvault=https://photos.example.org
```

The output lists each callback and the shared menu. Add `-apps-only` to print
just the JSON array for settings such as `TIDINGS_APPS` and `IMVAULT_APPS`.
This works offline and requires no passwords or existing configuration.

## Run the issuer

Choose a stable HTTPS address reachable by your browser and by the app servers. Use the app addresses that you open in your browser. Omit apps you do not want to connect.

```sh
./comfysso init -issuer https://id.example.org -email you@example.org \
  -app overlook=https://overlook.example.org -app folkweave=https://folkweave.example.org \
  -app tidings=https://tidings.example.org -app imvault=https://imvault.example.org \
  -app witmoot=https://witmoot.example.org -app songstead=https://songstead.example.org
```

The command prompts for your central password and creates a new private `comfysso-data/` directory. It generates the Dex configuration and a distinct client secret for each selected app. To require a second factor for all clients, add `-second-factor totp` or `-second-factor webauthn` during setup. Sign in to Dex with the email address you supplied.

```sh
(cd comfysso-data && DEX_SESSIONS_ENABLED=true ../dex serve dex.json)
```

Dex listens on loopback port 5556. Put it behind HTTPS using your reverse proxy. The session feature flag is required for browser sign-in to carry across apps. The generated configuration shares sessions across the explicitly registered Comfyware clients. [Caddy example](deploy/Caddyfile.example) [Dex session configuration](https://github.com/dexidp/dex/blob/v2.46.1/config.yaml.dist)

## Check setup

Run `comfysso doctor --state /path/to/comfysso-data` to check Dex discovery, app health, callback routes, and the redirect advertised by each running app. To check the settings you installed, add `--env overlook=/etc/conf.d/overlook` or the equivalent path for each app. Use `--offline` to check files only. The command reports missing and mismatched setting names and returns a nonzero status when a check fails.

## Connect accounts

1. Use builds that include Comfylib 0.10.1 or later. Copy each selected app's generated `<app>.env` values to its private service configuration and restart it. Overlook also needs named users configured.
2. Sign in locally and use **Account → Community sign-in** or your username menu in Overlook. Connect your ComfySSO identity once.
3. On future visits, select **Community sign-in**. The issuer asks for your password when you lack an active issuer session. The other apps can use that session as soon as you select Community sign-in there.

Each app decides who can join and what members can access. Give a new member
an invitation from each app they need, or have them join through that app's
open registration if you enabled it. After their first local sign-in, they can
link the same ComfySSO identity in every app they use. Issuer accounts are
created separately with `comfysso user`.

Each account can disconnect from **Community sign-in**. An operator can turn the feature off for an app by clearing its three `*_SHARED_*` variables and restarting it. An app sign-out ends only that app's session. Keep your local account available for recovery.

## Manage users and backups

Run `./comfysso user -username sam -email sam@example.org` to generate an entry for the `staticPasswords` array in `dex.json`. Restart Dex after editing the private configuration. To change a password, replace that member's `hash` and keep the same `userID` so existing identity links stay valid.

Back up the state directory and app data while the services are stopped. Keep the issuer address, Dex configuration, and SQLite data together when restoring.

## Verify

`go test -race ./...` checks configuration, private file permissions, and error handling. To include issuer integration tests, set `COMFYSSO_DEX_BIN` to the path of the Dex binary and rerun the tests.
