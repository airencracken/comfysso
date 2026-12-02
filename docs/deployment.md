# Host ComfySSO

Install with `emerge www-apps/comfysso` from the [Comfyware overlay](https://github.com/airencracken/comfyware#add-the-overlay) or download a [Linux archive](https://github.com/airencracken/comfysso/releases/latest). For manual installs, put `comfysso` and `comfysso-dex` in `/usr/local/bin`, create the `comfysso` account and group, and install a service example from `deploy/`.

1. As the ComfySSO service account, run the [initial setup](../README.md#run-the-issuer) with `-output /var/lib/comfysso/initial`. Move the generated files into `/var/lib/comfysso` so `dex.json` is next to the SQLite database. Keep the directory at mode 0700 and the generated files at 0600.
2. Put the issuer behind HTTPS with the [Caddy example](../deploy/Caddyfile.example). The service listens on `127.0.0.1:5556` by default.
3. With OpenRC, run `rc-service comfysso start` and optionally `rc-update add comfysso default`. With systemd, run `systemctl enable --now comfysso`.
4. Copy each generated app configuration to the corresponding private service environment and [connect the app accounts](../README.md#connect-accounts).

Stop the service before taking a file-level snapshot of the issuer database. Back up the database and configuration together and store any generated credentials privately.
