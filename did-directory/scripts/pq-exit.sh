#!/usr/bin/env bash
set -euo pipefail

# ============================================================================
# The exit check of the post-quantum rules, on this machine
#
#     did-directory/scripts/pq-exit.sh
#
# A DID is locked to ML-DSA keys, and then a change to it that is signed with
# its old classical key is refused: by the registry, and by a mirror that is fed
# the change with a receipt by the registry's own key. After that the freeze,
# the sunset, and a registry that is killed and started again. The test is
# e2e/pq_exit_test.go, and it runs the real programs.
#
# This script gives it a Postgres in a container, and removes the container and
# its volume whatever happens. It needs go, and podman or docker. It works from
# any folder, and takes about ten seconds once everything is built.
#
#   CONTAINER_ENGINE  podman or docker (default: the first of them that answers)
#   PQ_EXIT_IMAGE     the Postgres image (default: docker.io/library/postgres:16-alpine)
#
# With a database that is there already, no container is needed:
#
#     DID_DIRECTORY_TEST_DATABASE_URL=postgres://... \
#         go test -tags e2e -count=1 -v ./did-directory/e2e
# ============================================================================

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../e2e" && pwd)"
IMAGE="${PQ_EXIT_IMAGE:-docker.io/library/postgres:16-alpine}"
NAME="pq-exit-$$-$RANDOM"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/pq-exit.XXXXXX")"
LOG="$TMP/test.log"
ENGINE=""
STARTED=0
VOLUMES=""
TEST_PID=""
RESULT="it did not come to an end"
exec 3>&1

say() { echo "pq-exit: $*"; }
fail() { RESULT="$*"; exit 1; }

# on_exit removes all that this run has made, and nothing else: the test, by its PID, and
# the container, by its name. The last line says how it went.
on_exit() {
    local code=$?
    trap '' INT TERM HUP
    exec >&3 # A signal can come while a command writes to /dev/null, and this would go there too.
    if [ -n "$TEST_PID" ] && kill -TERM "$TEST_PID" 2>/dev/null; then
        # It ends the programs that it runs, and drops its schemas.
        wait "$TEST_PID" 2>/dev/null || true
    fi
    if [ "$STARTED" = 1 ]; then
        "$ENGINE" kill "$NAME" >/dev/null 2>&1 || true # rm alone may wait for it to stop.
        "$ENGINE" rm -f -v "$NAME" >/dev/null 2>&1 || true
        # What is left, and "unknown" when the engine does not say.
        local left
        left=$("$ENGINE" ps -aq --filter "name=$NAME" 2>/dev/null) || left="unknown"
        for v in $VOLUMES; do
            "$ENGINE" volume inspect "$v" >/dev/null 2>&1 && left="$left volume $v"
        done
        if [ -n "$left" ]; then
            say "COULD NOT REMOVE the container $NAME, or its volume: $left"
            [ "$code" -ne 0 ] || { code=1; RESULT="something is left behind"; }
        else
            say "the database is gone, its container and its volume"
        fi
    fi
    if [ "$code" -ne 0 ] && [ -s "$LOG" ]; then
        sed 's/^/    /' "$LOG"
    fi
    rm -rf "$TMP"
    if [ "$code" -eq 0 ]; then
        say "PASSED in ${SECONDS}s: a locked DID takes no classical signature, on the registry or on a mirror"
    else
        say "FAILED after ${SECONDS}s: $RESULT"
    fi
    exit "$code"
}
trap on_exit EXIT
trap 'RESULT="interrupted"; exit 130' INT
trap 'RESULT="terminated"; exit 143' TERM
trap 'RESULT="hung up"; exit 129' HUP

command -v go >/dev/null || fail "go is not installed"
for e in ${CONTAINER_ENGINE:-podman docker}; do
    if command -v "$e" >/dev/null && "$e" info >/dev/null 2>&1; then
        ENGINE=$e
        break
    fi
done
[ -n "$ENGINE" ] || fail "neither podman nor docker answers (tried: ${CONTAINER_ENGINE:-podman docker})"

say "building the test"
(cd "$E2E_DIR" && go test -c -tags e2e -o "$TMP/e2e.test" .) || fail "it does not build"

# The engine chooses a free port. The password is no secret: nothing but this machine
# reaches the port, and the database lives for seconds.
say "starting Postgres with $ENGINE, in the container $NAME"
STARTED=1
"$ENGINE" run -d --name "$NAME" -p 127.0.0.1::5432 -e POSTGRES_PASSWORD=postgres "$IMAGE" >/dev/null || fail "the container does not start"
VOLUMES=$("$ENGINE" container inspect --format '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}' "$NAME")
PORT=$("$ENGINE" port "$NAME" 5432/tcp | head -1 | sed 's/.*://')
[ -n "$PORT" ] || fail "the container has no port"
psql() { "$ENGINE" exec "$NAME" psql -h 127.0.0.1 -U postgres -Atc "$1"; }
# Over TCP: while the image sets the database up, it listens on a socket alone.
DEADLINE=$((SECONDS + 60))
until psql 'SELECT 1' >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$DEADLINE" ] || fail "Postgres does not answer"
    sleep 0.2
done

# A registry takes no writes if its database's clock is more than a second off. On a Mac the
# containers run in a virtual machine, whose clock can fall behind while the Mac sleeps.
THERE=$(psql 'SELECT extract(epoch FROM clock_timestamp())::bigint')
HERE=$(date +%s)
SKEW=$((HERE - THERE))
if [ "${SKEW#-}" -gt 1 ]; then
    fail "the clock of the containers is ${SKEW#-}s off, and a registry then takes no writes. Set it right (podman machine ssh sudo chronyc makestep), and run this again"
fi

say "running the test, with the database on port $PORT"
cd "$E2E_DIR"
DID_DIRECTORY_TEST_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:$PORT/postgres?sslmode=disable" \
    "$TMP/e2e.test" -test.v -test.count=1 -test.timeout=5m >"$LOG" 2>&1 &
TEST_PID=$!
CODE=0
wait "$TEST_PID" || CODE=$?
TEST_PID=""
[ "$CODE" -eq 0 ] || fail "the test failed, see above"
# A test that was skipped ends well too.
grep -q '^--- PASS: TestPostQuantumExit' "$LOG" || fail "the test did not run, see above"
echo
sed -nE 's/^ +pq_exit_test\.go:[0-9]+: /  /p' "$LOG"
echo
