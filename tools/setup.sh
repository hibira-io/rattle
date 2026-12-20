#!/usr/bin/env bash
# Checks out Rattle at RATTLE_COMMIT into .rattle/ and gets its compiler.
#
#   tools/setup.sh               # download our prebuilt compiler for that commit
#   tools/setup.sh --bootstrap   # or build it from source (4 to 6 hours, 32 GiB)
#
# Rattle needs x86-64 Linux with AVX2, gcc and Bazelisk installed as `bazel`.
set -euo pipefail
cd "$(dirname "$0")/.."
commit="$(cat RATTLE_COMMIT)"

if [ ! -d .rattle/.git ]; then
  git init -q .rattle
  git -C .rattle remote add origin https://github.com/anthropics/rattle
fi
if [ "$(git -C .rattle rev-parse HEAD 2>/dev/null || true)" != "$commit" ]; then
  GIT_LFS_SKIP_SMUDGE=1 git -C .rattle fetch -q --depth 1 origin "$commit"
  git -C .rattle checkout -q --detach FETCH_HEAD
fi

if [ "${1:-}" = "--bootstrap" ]; then
  (cd .rattle/antt && rustup target add x86_64-unknown-linux-musl)
  (cd .rattle/rattle && ./bootstrap.sh)
elif [ ! -x .rattle/rattle/build/rattle ]; then
  tag="compiler-${commit:0:12}"
  url="https://github.com/hibira-io/rattle/releases/download/${tag}/rattle-x86_64-linux.tar.gz"
  echo "Downloading the Rattle compiler for ${commit:0:12}"
  mkdir -p .rattle/rattle/build
  curl -fsSL "$url" | tar -xz -C .rattle/rattle/build
  (cd .rattle/rattle/build && sha256sum -c rattle.sha256)
fi
echo "Rattle ${commit:0:12} is ready: bazel build //hibira/... //examples/... proves the crate."
