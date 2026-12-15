#!/usr/bin/env bash
# From the repo root, build Silver with kurtosis/build-image.sh silver:pq-devnet-5.
# package=$(kurtosis/pq-devnet-5/prepare.sh)
# kurtosis run --enclave pq5-024 "$package" --args-file kurtosis/net-pq-devnet-5.yaml --image-download missing
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$here/../.cache"
work="$(mktemp -d "$(cd "$here/../.cache" && pwd)/pq-024.XXXXXX")"

prepare_source() {
    local repo="$1" revision="$2"
    git init -q "$work/$repo"
    git -C "$work/$repo" fetch -q --depth 1 "https://github.com/ethpandaops/$repo.git" "$revision"
    git -C "$work/$repo" checkout -q --detach "$revision"
    git -C "$work/$repo" apply --unidiff-zero "$here/$repo.patch"
}

prepare_source ethereum-package 7ab2d530089627d9bda984e5600b77cb8c253841
prepare_source eth-beacon-genesis c1b4eb6ac1eb7cc89d43973dbfb23d178c859da7
(
    cd "$work/eth-beacon-genesis"
    go test ./...
    make build
    docker build -t ethereum-genesis-generator:pq-024-local -f - bin <<'DOCKERFILE'
FROM ethpandaops/ethereum-genesis-generator@sha256:34e8c995b970c292b44a55c5ffa63f2c939dc4f20a3b1cf2959c95225483f14a
COPY eth-genesis-state-generator /usr/local/bin/
RUN eth-genesis-state-generator --help >/dev/null
DOCKERFILE
) >&2
printf '%s\n' "$work/ethereum-package"
