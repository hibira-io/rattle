#!/usr/bin/env bash
# Runs one part of Rattle's bootstrap.sh, so CI can spread it over jobs of
# at most six hours. build/ carries over from the part before.
#
#   tools/bootstrap-stage.sh 1   # AnTT, then the stage-1 compiler
#   tools/bootstrap-stage.sh 2   # the full compiler, built by stage 1
#   tools/bootstrap-stage.sh 3   # a dev build of it, which is build/rattle
#
# The dev build is a working compiler. bootstrap.sh goes on to two O3
# builds that must match; we skip those to save hours.
set -euo pipefail
part="$1"
cd "$(dirname "$0")/../.rattle/rattle"
source bootstrap/steps.sh
export ANTT_CACHE_DIR=$PWD/build/stage1/antt-cache
mkdir -p build/stage{1..3}

echo "Stage 0"
build_antt
generate_sources
bootstrap/mounts/generate.sh

case "$part" in
  1)
    echo "Stage 1"
    compile_with_antt build/stage1/bootstrap
    ;;
  2)
    echo "Stage 2"
    compile_with_prover build/stage1/bootstrap build/stage2
    build_image
    link build/stage1/bootstrap build/stage2 rattle --image $image
    ;;
  3)
    echo "Stage 3"
    build_image
    optimize build/stage2/rattle build/stage3
    link build/stage2/rattle build/stage3 rattle --image $image
    install build/stage3/rattle build/rattle
    (cd build && sha256sum rattle > rattle.sha256 && cat rattle.sha256)
    ;;
esac
