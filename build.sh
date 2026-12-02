#!/usr/bin/env bash
# Dependency-free build for Credence: needs only a JDK 21 (javac + java).
#
#   ./build.sh build            compile all modules
#   ./build.sh test [filter]    compile + run all tests (filter = substring of Class.method)
#   ./build.sh demo             run the end-to-end quickstart (prints time-to-first-transaction)
#   ./build.sh clean
#
# Module dependency rules are enforced here: each module is compiled against ONLY its declared
# dependencies, so an accidental import across a layer boundary fails the build.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="$ROOT/build"
MODULES=(credence-protocol credence-server credence-sdk credence-examples)

declare -A MAIN_DEPS=(
  [credence-protocol]=""
  [credence-server]="credence-protocol"
  [credence-sdk]="credence-protocol"
  [credence-examples]="credence-protocol credence-server credence-sdk"
)
# Test-scope extras (the SDK is integration-tested against the real server).
declare -A TEST_DEPS=(
  [credence-protocol]=""
  [credence-server]=""
  [credence-sdk]="credence-server"
  [credence-examples]=""
)

JAVAC=(javac --release 21 -encoding UTF-8 -parameters -Xlint:all,-serial,-processing -Werror)
filter_noise() { grep -v -E '^Picked up (JAVA_TOOL_OPTIONS|_JAVA_OPTIONS)' || true; }

classpath_for() { # $1 = space separated module list
  local cp="" m
  for m in $1; do cp="$cp:$OUT/$m/classes"; done
  echo "${cp#:}"
}

compile_testkit() {
  mkdir -p "$OUT/testkit"
  find "$ROOT/testkit/src" -name '*.java' > "$OUT/testkit.sources"
  "${JAVAC[@]}" -d "$OUT/testkit" @"$OUT/testkit.sources" 2> >(filter_noise >&2)
}

compile_main() {
  local m="$1" src="$ROOT/$1/src/main/java"
  mkdir -p "$OUT/$m/classes"
  find "$src" -name '*.java' > "$OUT/$m.main.sources"
  [ -s "$OUT/$m.main.sources" ] || return 0
  local cp; cp="$(classpath_for "${MAIN_DEPS[$m]}")"
  echo "== compile $m"
  "${JAVAC[@]}" ${cp:+-cp "$cp"} -d "$OUT/$m/classes" @"$OUT/$m.main.sources" 2> >(filter_noise >&2)
  [ -d "$src/../resources" ] && cp -r "$src/../resources/." "$OUT/$m/classes/" || true
}

compile_tests() {
  local m="$1" src="$ROOT/$1/src/test/java"
  mkdir -p "$OUT/$m/test-classes"
  find "$src" -name '*.java' > "$OUT/$m.test.sources" 2>/dev/null || true
  [ -s "$OUT/$m.test.sources" ] || return 0
  local cp; cp="$(classpath_for "$m ${MAIN_DEPS[$m]} ${TEST_DEPS[$m]}"):$OUT/testkit"
  # TEST_DEPS modules need their own main deps on the classpath too.
  local d
  for d in ${TEST_DEPS[$m]}; do cp="$cp:$(classpath_for "${MAIN_DEPS[$d]}")"; done
  "${JAVAC[@]}" -cp "$cp" -d "$OUT/$m/test-classes" @"$OUT/$m.test.sources" 2> >(filter_noise >&2)
}

run_tests() {
  local m="$1"
  [ -s "$OUT/$m.test.sources" ] || return 0
  local cp; cp="$(classpath_for "$m ${MAIN_DEPS[$m]} ${TEST_DEPS[$m]}"):$OUT/$m/test-classes:$OUT/testkit"
  local d
  for d in ${TEST_DEPS[$m]}; do cp="$cp:$(classpath_for "${MAIN_DEPS[$d]}")"; done
  echo "== test $m"
  java -cp "$cp" ${TEST_FILTER:+-Dtest="$TEST_FILTER"} dev.credence.testkit.Runner "$OUT/$m/test-classes" 2> >(filter_noise >&2)
}

cmd="${1:-build}"
case "$cmd" in
  clean) rm -rf "$OUT" ;;
  build)
    mkdir -p "$OUT"
    for m in "${MODULES[@]}"; do compile_main "$m"; done
    ;;
  test)
    TEST_FILTER="${2:-}"
    mkdir -p "$OUT"
    compile_testkit
    for m in "${MODULES[@]}"; do compile_main "$m"; done
    for m in "${MODULES[@]}"; do compile_tests "$m"; done
    for m in "${MODULES[@]}"; do run_tests "$m"; done
    ;;
  demo)
    "$0" build
    cp="$(classpath_for "${MODULES[*]}")"
    java -cp "$cp" dev.credence.examples.Quickstart 2> >(filter_noise >&2)
    ;;
  *) echo "usage: $0 {build|test [filter]|demo|clean}" >&2; exit 2 ;;
esac
