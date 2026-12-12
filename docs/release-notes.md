# ComfySSO 0.2.0

Use `comfysso plan` to preview callback addresses before setting up Dex.
Add `-apps-only` for an Apps menu that can be reused across the suite.
Planning reads no credentials and writes no files. Dex remains at 2.46.1.

This release uses Comfylib 0.19.0. Back up the data directory before upgrading.

# ComfySSO 0.1.3

Run `comfysso doctor` to check Dex discovery, app health, callback routes, and the redirect each app advertises. Use `--offline` for local configuration checks. The report names missing or mismatched settings without revealing client secrets.

Dex 2.46.1 remains the packaged issuer.

This release uses Comfylib 0.13.0.
