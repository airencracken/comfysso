#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
fail() { printf '%s\n' "$*" >&2; exit 1; }

app=comfysso
version=$(cat VERSION) || exit 1
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Invalid VERSION'
[[ $# == 1 ]] || fail 'Usage: scripts/release.sh OUTPUT_DIRECTORY'
mkdir -p "$1" || exit 1
output=$(realpath "$1") || exit 1
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT

export GOWORK=off GOTOOLCHAIN=local
arch=$(go env GOARCH) || exit 1
[[ $(go env GOOS) == linux && ( $arch == amd64 || $arch == arm64 ) ]] || fail 'Build on Linux amd64 or arm64'
name="${app}_${version}_linux_${arch}"
stage="$work/$name"
mkdir "$stage" || exit 1
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$version" -o "$stage/$app" . || exit 1
test "$("$stage/$app" --version)" = "$version" || fail 'Unexpected binary version'
dex=${COMFYSSO_DEX_SOURCE:-}
[[ -n $dex ]] || fail 'Set COMFYSSO_DEX_SOURCE to the pinned Dex checkout'
[[ $(git -C "$dex" rev-parse HEAD) == 75eb19238e10fc4750e7efb05a4031b254b04029 ]] || fail 'Use Dex v2.46.1'
[[ -z $(git -C "$dex" status --porcelain) ]] || fail 'Use a clean Dex checkout'
(cd "$dex" && CGO_ENABLED=1 go build -trimpath -tags 'netgo osusergo sqlite_omit_load_extension' -ldflags '-X main.version=v2.46.1 -linkmode external -extldflags -static' -o "$stage/comfysso-dex" ./cmd/dex) || exit 1
cp "$dex/LICENSE" "$stage/DEX-LICENSE" || exit 1
cp -R LICENSE README.md deploy docs "$stage/" || exit 1
tar -czf "$output/$name.tar.gz" -C "$work" "$name" || exit 1
