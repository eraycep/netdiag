#!/usr/bin/env bash
set -euo pipefail

tag=${1:?usage: package-release.sh vX.Y.Z output-directory}
output=${2:?missing output directory}
if [[ ! $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Expected a stable release tag such as v0.1.0" >&2
    exit 1
fi

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
name="netdiag-$tag-linux-amd64"
package="$stage/$name"
mkdir -p "$package/bin" "$package/LICENSES/dependencies"
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
for command in netdiag netdiag-workload; do
    go build -mod=readonly -trimpath -o "$package/bin/$command" "./cmd/$command"
done
cp -R README.md LICENSE LICENSES examples docs "$package/"
for module in github.com/cilium/ebpf github.com/google/renameio/v2 golang.org/x/sys; do
    source_dir=$(go list -m -f '{{.Dir}}' "$module")
    cp "$source_dir/LICENSE" "$package/LICENSES/dependencies/${module//\//_}.txt"
done
cp "$(go env GOROOT)/LICENSE" "$package/LICENSES/dependencies/go.txt"

mkdir -p "$output"
tar -czf "$output/$name.tar.gz" -C "$stage" "$name"
mkdir "$stage/check"
tar -xzf "$output/$name.tar.gz" -C "$stage/check"
(
    cd "$stage/check/$name"
    ./bin/netdiag analyze examples/connect/impaired.json
    ./bin/netdiag compare examples/qdisc/baseline.json examples/qdisc/impaired.json
)
(cd "$output" && sha256sum "$name.tar.gz" > SHA256SUMS && sha256sum --check SHA256SUMS)
