#!/usr/bin/env bash
set -euo pipefail
version=${1:?version required}
src=$PWD/docker/_build
repo=${APT_REPO:-/work/velor-apt}
exec 9>"$repo.release.lock"
flock -w 900 9
cd "$repo"
test -z "$(git status --porcelain)"
test "$(git branch --show-current)" = main
git pull --ff-only
test "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)"
files=()
for arch in amd64 arm64; do
    for part in client server; do
        pkg=gateryx-$part
        file=$src/$pkg-$arch.deb
        old=$(reprepro -b repo -A "$arch" list stable "$pkg" | awk '{print $NF}')
        if [[ $old == "$version" ]]; then
            cmp "$file" "repo/pool/main/g/$pkg/${pkg}_${version}_$arch.deb"
        else
            if [[ -n $old ]]; then dpkg --compare-versions "$version" gt "$old"; fi
            files+=("$file")
        fi
    done
done
if (( ${#files[@]} )); then
    reprepro -b repo includedeb stable "${files[@]}"
    reprepro -b repo check stable
    gpg --batch --status-fd 1 --verify repo/dists/stable/InRelease | grep "VALIDSIG 5E2E91DEA52B6DECF930E4DCDC9FD3D6FA1CD4C1 "
    git add repo/db repo/dists repo/pool
    git commit -m "Release Gateryx $version for amd64 and arm64"
    git push origin main
fi
just pub
for arch in amd64 arm64; do
    index=dists/stable/main/binary-$arch/Packages
    curl -fsS --retry 3 "https://apt.velor.is/$index" | cmp - "repo/$index"
    for part in client server; do
        pkg=gateryx-$part
        curl -fsS --retry 3 "https://apt.velor.is/pool/main/g/$pkg/${pkg}_${version}_$arch.deb" | cmp - "$src/$pkg-$arch.deb"
    done
done
