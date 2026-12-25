#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH" GIT_TERMINAL_PROMPT=0
export NVM_DIR="$HOME/.nvm"
if [[ -s "$NVM_DIR/nvm.sh" ]]; then
    set +u
    source "$NVM_DIR/nvm.sh"
    if [[ $1 == build ]]; then nvm install 24; fi
    nvm use 24
    set -u
fi
version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
head=$(git rev-parse HEAD)
echo "Gateryx $version $head"
out=$PWD/target/gateryx-release
image=velortech/gateryx
mkdir -p "$out"
audit() {
    cargo audit --deny warnings
    for ui in system auth; do
        echo "Auditing $ui"
        (cd "$ui"; npm audit --include=dev --audit-level=low)
    done
}
check_source() {
    git diff --quiet HEAD --
    test "$head" = "$(git ls-remote origin refs/heads/main | cut -f1)"
    local tag
    tag=$(git ls-remote origin "refs/tags/v$version")
    test -z "$tag"
}
case "${1:-}" in
build)
    check_source
    audit
    for ui in system auth; do
        (cd "$ui"; npm ci --include=dev --no-audit --no-fund; npm run build; test -s dist/index.html)
    done
    mkdir -p docker/_build
    rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
    docker build -t gateryx-build:jammy - < ci/Dockerfile
    mkdir -p target/jammy target/cargo-home
    CARGO_HOME="$PWD/target/cargo-home" cargo fetch --locked
    docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/build \
        -v "$(rustc --print sysroot):/rust:ro" -v "$PWD/target/jammy:/build" \
        -v "$PWD/target/cargo-home:/cargo" -v "$PWD:/src:ro" -w /src \
        gateryx-build:jammy cargo build --frozen --release --bins --features full,openssl-vendored \
        --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu
    for arch in amd64 arm64; do
        case "$arch" in
            amd64) target=x86_64-unknown-linux-gnu ;;
            arm64) target=aarch64-unknown-linux-gnu ;;
        esac
        (cd make-deb; TARGET_DIR=target/jammy RUST_TARGET="$target" DEB_ARCH="$arch" ./build.sh)
        for part in client server; do
            file=make-deb/gateryx-$part-$version-$arch.deb
            test "$(dpkg-deb -f "$file" Package)" = "gateryx-$part"
            test "$(dpkg-deb -f "$file" Version)" = "$version"
            test "$(dpkg-deb -f "$file" Architecture)" = "$arch"
            cp "$file" "docker/_build/gateryx-$part-$arch.deb"
        done
    done
    sha256sum docker/_build/gateryx-{client,server}-{amd64,arm64}.deb > "$out/manifest"
    echo "$head" > "$out/built"
    ;;
test|publish)
    test "$head" = "$(cat "$out/built")"
    sha256sum -c "$out/manifest"
    builder=gateryx-multi
    if ! docker buildx inspect "$builder" >/dev/null 2>&1; then
        docker buildx create --name "$builder" --driver docker-container
    fi
    docker buildx inspect "$builder" --bootstrap
    build=(docker buildx build --builder "$builder" --platform linux/amd64,linux/arm64)
    if [[ $1 == test ]]; then
        cargo test --locked --features full --all-targets
        "${build[@]}" --pull docker
        sha256sum "$out/built" "$out/manifest" > "$out/tested"
        exit 0
    fi
    sha256sum -c "$out/tested"
    check_source
    audit
    bash ci/publish-deb.sh "$version"
    "${build[@]}" -t "$image:$version" -t "$image:latest" --push docker
    for tag in "$version" latest; do
        docker buildx imagetools inspect "$image:$tag" --raw | python3 -c 'import json,sys
arches={m["platform"]["architecture"] for m in json.load(sys.stdin)["manifests"] if m["platform"]["os"]=="linux"}
assert {"amd64","arm64"} <= arches, arches'
    done
    ;;
*) echo "usage: $0 build|test|publish" >&2; exit 2 ;;
esac
