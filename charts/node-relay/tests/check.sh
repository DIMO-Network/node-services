#!/usr/bin/env bash
# Renders the chart as Argo CD does for dev and prod and checks the result. CI's job `chart` runs it; run it yourself after any change under
# charts/. Needs helm, promtool and jq, and no cluster. RUNBOOK=<node-control>/docs/runbooks/node-relay.md also checks that every alert's
# link leads somewhere: the runbook is in another repository. Prints one line per check and exits 1 if any fails.
# shellcheck disable=SC2329 # check runs its functions by name
set -euo pipefail

cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

dev=(node-relay-dev . --namespace dev)
prod=(node-relay-prod . --namespace prod -f values-prod.yaml)
render() { helm template "$@" --set allowPlaceholders=true; }

failed=0
check() { # check NAME COMMAND...
  local name=$1 out
  shift
  if out=$("$@" 2>&1); then echo "ok    $name"; else
    echo "FAIL  $name${out:+: $out}"
    failed=1
  fi
}
has() { grep -qE -- "$2" "$WORK/$1" || { echo "no line of $1 matches $2"; return 1; }; }
hasnt() { # grep's 1 is "no match"; 2 is a broken pattern, which must not pass
  local rc=0
  grep -niE -- "$2" "$WORK/$1" || rc=$?
  [[ $rc == 1 ]]
}
setting() { sed -nE "s/^  $2: \"([^\"]*)\"\$/\1/p" "$WORK/$1"; }

render "${dev[@]}" >"$WORK/dev"
render "${prod[@]}" >"$WORK/prod"
check "lint dev" helm lint . --set allowPlaceholders=true
check "lint prod" helm lint . -f values-prod.yaml --set allowPlaceholders=true

# Placeholders: refused while there are any, and only then.
for values in values.yaml values-prod.yaml; do
  check "$values never lets a placeholder through" bash -c "! grep -E '^allowPlaceholders: *[^ f]' $values"
done
refused() {
  local out
  if ! out=$(helm template "$@" 2>&1); then
    grep -q 'still a placeholder: ' <<<"$out" || { echo "$out"; return 1; }
  elif grep -hiE 'placeholder' <<<"$out"; then return 1; fi
}
check "dev refuses placeholders" refused "${dev[@]}"
check "prod refuses placeholders" refused "${prod[@]}"
filled=(--set image.tag=abcdef0 --set-string env.RELAY_DID=did:dimo:abcdefghijklmnopqrstuvwx)
check "prod renders once they are filled in" helm template "${prod[@]}" "${filled[@]}"
half() { ! helm template "${prod[@]}" --set image.tag=abcdef0 >/dev/null 2>&1; }
check "a placeholder DID alone is refused" half

for env in dev prod; do
  # node-control's Linkerd rule names this identity.
  check "$env: the pod runs as node-relay-$env" has $env "^ +serviceAccountName: node-relay-$env\$"
  check "$env: node-control's internal address" has $env "^  NODE_CONTROL_INTERNAL_URL: \"http://node-control-$env\.$env\.svc\.cluster\.local:8082\"\$"
  check "$env: Go knows 90% of the memory limit" test "$(grep -A1 'name: GOMEMLIMIT$' "$WORK/$env" | sed -n 's/^ *value: "\(.*\)MiB"$/\1/p')" = \
    "$(($(sed -n '/^ *limits:$/,/requests:/s/^ *memory: \([0-9]*\)Mi$/\1/p' "$WORK/$env") * 9 / 10))"
  check "$env: liveness touches nothing" test "$(grep -A3 'livenessProbe:' "$WORK/$env" | grep -c 'path: /live$')" = 1
  check "$env: readiness needs the database" test "$(grep -A3 'readinessProbe:' "$WORK/$env" | grep -c 'path: /ready$')" = 1
  check "$env: no Ingress, no NetworkPolicy, no Namespace" hasnt $env '^kind: (Ingress|NetworkPolicy|Namespace)$'
  check "$env: metrics and probes are on no route" bash -c "! awk '/^kind: /{k=\$2} k==\"HTTPRoute\"' '$WORK/$env' | grep 8888"
  check "$env: only the API is public" test "$(awk '/^kind: /{k=$2} k=="HTTPRoute" && /value: /{print $2}' "$WORK/$env")" = '"/v1/"'
  check "$env: egress skips Linkerd for 443 only" has $env 'config\.linkerd\.io/skip-outbound-ports: "443"$'
  check "$env: 5 requests a second for each client" has $env '^    average: 5$'
  check "$env: no AWS role" hasnt $env 'eks\.amazonaws\.com/role-arn'
  check "$env: no secret value" hasnt $env 'BEGIN [A-Z ]*PRIVATE KEY|postgres(ql)?://|password'
  check "$env: the signing key comes from Secrets Manager" test "$(grep -A3 'secretKey: SIGNING_KEY' "$WORK/$env" | grep -cE "key: $env/node-relay|property: did/signing-key")" = 2
  check "$env: every setting is a string" bash -c "! sed -n '/^kind: ConfigMap/,/^---/p' '$WORK/$env' | sed -n '/^data:/,/^---/p' | grep -E '^  [A-Z_]+: [^\"]'"
done
# Traefik drops a route whose Middleware has two types, and the HTTPRoute still says Accepted.
middlewares() { # middlewares FILE: each Middleware's name with its types, and the names that the route's filters refer to
  awk '/^---/{k=""} /^kind: /{k=$2} k=="Middleware" && /^  name: /{n=$2} k=="Middleware" && /^  [a-zA-Z]+:$/ && s{print n, $1} {s = k=="Middleware" && (/^spec:/ || s && /^  /)}
    k=="HTTPRoute" && /^ +kind: Middleware$/{getline; print "ref", $2}' "$WORK/$1" | sort
}
render "${prod[@]}" --set route.rateLimit.inFlight=10 >"$WORK/inflight"
check "a limit on requests at once is a Middleware of its own, and the route has both" test "$(middlewares inflight)" = \
  "$(printf '%s\n' 'node-relay-prod-inflight inFlightReq:' 'node-relay-prod-ratelimit rateLimit:' 'ref node-relay-prod-inflight' 'ref node-relay-prod-ratelimit')"
check "without it there is one" test "$(middlewares prod)" = "$(printf '%s\n' 'node-relay-prod-ratelimit rateLimit:' 'ref node-relay-prod-ratelimit')"
check "prod: two replicas, or none while it is stopped on purpose" has prod '^  replicas: [02]$'
check "prod: one always stays" has prod '^  minAvailable: 1$'
check "prod: Polygon's vehicles" test "$(setting prod CHAIN_ID) $(setting prod VEHICLE_NFT_ADDRESS)" = "137 0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF"
check "prod has no dev values" hasnt prod 'dev\.dimo\.(zone|org)|kafka-dev-|-dev\.dev\.|identity-api-dev|80002|key: dev/'

# The program reads exactly the settings the chart gives it.
settings() {
  local known given
  known=$(grep -oE 'env:"[A-Z_]+"' ../../relay/internal/app/settings.go | cut -d'"' -f2 | sort)
  given=$( (sed -n '/^kind: ConfigMap/,/^---/p' "$WORK/prod" | grep -oE '^  [A-Z_]+:' | tr -d ' :'; grep -oE 'secretKey: [A-Z_]+' "$WORK/prod" | cut -d' ' -f2) | sort)
  comm -13 <(echo "$known") <(echo "$given") | grep . && { echo "not settings"; return 1; }
  comm -23 <(echo "$known") <(echo "$given") | grep -vxE 'DAUTH_ISSUER|DAUTH_JWKS_URL' && { echo "not in the chart"; return 1; }
  return 0
}
check "the settings are the program's" settings
secret() { sed -nE 's/^ +name: (node-relay-prod-secret-[0-9a-f]{8})$/\1/p' "$WORK/restart" | sort | uniq -c | tr -s ' '; }
render "${prod[@]}" --set-string podAnnotations.node-relay/restore=1798027200 >"$WORK/restart"
check "a restart waits for a fresh secret" test "$(secret | grep -c '^ 2 ')" = 1 # the ExternalSecret's target and the pod's envFrom

# The rules and the dashboard.
for env in dev prod; do
  sed -n '/^kind: PrometheusRule/,/^---/p' "$WORK/$env" | sed -n '/^spec:/,/^---/p' | sed -e '1d' -e '/^---/d' -e 's/^  //' >"$WORK/$env-rules.yaml"
  check "$env: promtool accepts the rules" promtool check rules "$WORK/$env-rules.yaml"
done
cp tests/rules-tests.yaml "$WORK/"
check "the alerts fire when they should" promtool test rules "$WORK/rules-tests.yaml"
for a in Down NodeBehind NearLoss DataLost RefusedByNode RefusedByMost CertificateExpiring CheckBlind VehiclesWaiting NoKafka NoNodeList Memory OwnersBehind TooManyNodes NearlyFull NodeNearlyFull NodeUnlisted MostUnlisted; do
  check "alert NodeRelay$a, once" test "$(grep -c "alert: NodeRelay$a\$" "$WORK/prod")" = 1
done
nodes() { # nodes LIMIT COUNT
  [[ $(render "${prod[@]}" --set "resources.limits.memory=$1" | sed -n 's/^ *count by (namespace, pod).*) > //p') == "$2" ]] || { echo "$1 isn't for $2 nodes"; return 1; }
}
limits() { nodes 512Mi 8 && nodes 566Mi 8 && nodes 622Mi 10; }
check "the memory limit says how many nodes are too many" limits
full() { # the alerts follow the settings
  render "${prod[@]}" --set-string env.MAX_VEHICLES=4000,env.MAX_VEHICLES_PER_NODE=1200 >"$WORK/more"
  has more '^ *sum by .*state!="stopped".* > 0\.8 \* 4000$' && has more 'max by .*node_relay_linked_vehicles.* > 0\.8 \* 1200\) > 15$'
}
check "nearly full is 80% of what the settings allow" full
check "every alert has a runbook" test "$(grep -c 'runbook_url: .*/docs/runbooks/node-relay\.md#' "$WORK/prod")" = "$(grep -c -- '- alert: ' "$WORK/prod")"
check "every alert has a description, or Discord refuses it" test "$(grep -c '^ *description: ' "$WORK/prod-rules.yaml")" = "$(grep -c -- '- alert: ' "$WORK/prod")"
anchors() {
  local a
  for a in $(grep -oE 'node-relay\.md#[a-z-]+' "$WORK/prod" | cut -d'#' -f2 | sort -u); do
    grep -E '^#+ ' "$RUNBOOK" | tr '[:upper:]' '[:lower:]' | sed -E 's/^#+ //; s/[^a-z0-9 -]//g; s/ /-/g' | grep -x "$a" >/dev/null || { echo "no heading $a in $RUNBOOK"; return 1; }
  done
}
[[ -z ${RUNBOOK:-} ]] || check "every runbook link leads somewhere" anchors
check "prod: Grafana finds the dashboard" has prod '^    grafana_dashboard: "1"$'
check "dev: no dashboard" hasnt dev grafana_dashboard
jq '{groups: [{name: "panels", rules: [.panels[] | (.targets // [])[] | {record: "x", expr: (.expr | gsub("\\$namespace"; "prod"))}] | unique}]}' \
  dashboards/node-relay.json >"$WORK/panels.json"
check "promtool accepts the dashboard's queries" promtool check rules --lint=none "$WORK/panels.json"
# Every metric that a rule or a panel names is one the program has.
metrics() {
  local m
  for m in $(cat "$WORK/prod-rules.yaml" "$WORK/panels.json" | grep -oE 'node_relay_[a-z_]+' | sed 's/_bucket$//' | sort -u); do
    grep -q "\"$m\"" ../../relay/internal/metrics/metrics.go || { echo "$m is no metric of the program"; return 1; }
  done
}
check "the metrics are the program's" metrics

exit "$failed"
