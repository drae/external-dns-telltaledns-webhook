#!/usr/bin/env bash
# End-to-end test: ExternalDNS or DNSWeaver -> this webhook -> TelltaleDNS, all real, in Docker.
# Needs docker, curl, jq and go, and IMAGE set to the webhook image to test.
# Usage: run.sh [records|limits|dnsweaver]. Without an argument all run, side by side.
set -euo pipefail

if [ $# -eq 0 ]; then
  logs=$(mktemp -d)
  "$0" limits >"$logs/limits" 2>&1 & limits=$!
  "$0" dnsweaver >"$logs/dnsweaver" 2>&1 & dnsweaver=$!
  status=0
  "$0" records || status=1
  wait "$limits" || status=1
  wait "$dnsweaver" || status=1
  cat "$logs"/*; rm -rf "$logs"
  exit "$status"
fi

: "${IMAGE:?set IMAGE to the webhook image to test}"
# renovate: datasource=docker
TELLTALE_IMAGE=${TELLTALE_IMAGE:-ghcr.io/paimonsoror/telltale:0.14.0}
# renovate: datasource=docker
EXTERNAL_DNS_IMAGE=${EXTERNAL_DNS_IMAGE:-registry.k8s.io/external-dns/external-dns:v0.24.0}
# renovate: datasource=docker
DNSWEAVER_IMAGE=${DNSWEAVER_IMAGE:-ghcr.io/maxfield-allison/dnsweaver:v3.6.1}
# renovate: datasource=docker
BUSYBOX_IMAGE=${BUSYBOX_IMAGE:-busybox:1.37}

cd "$(dirname "$0")"
scenario=$1
id=edtw-e2e-$scenario-$$
work=$(mktemp -d)
chmod 755 "$work"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- webhook log"; docker logs "$id-webhook" 2>&1 | tail -40 || true
    for host in a b; do docker logs "$id-dnsweaver-$host" 2>&1 | tail -30 || true; done
    echo "--- telltale log"; docker logs "$id-telltale" 2>&1 | tail -15 || true
  fi
  docker ps -aq --filter "name=^$id-" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

# Reads all of its input, so that the command before the pipe never fails on a closed one.
has() { grep -- "$1" >/dev/null; }
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }
retry() { for _ in $(seq 40); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; fail "gave up waiting for: $*"; }

CGO_ENABLED=0 go build -o "$work/source" ./source
echo '[]' >"$work/endpoints.json"

docker network create "$id" >/dev/null
docker run -d --name "$id-telltale" --network "$id" --network-alias telltale -p 127.0.0.1::8053 \
  --tmpfs /var/lib/telltale:mode=1777 -v "$PWD/telltale.toml:/etc/telltale/telltale.toml:ro" \
  "$TELLTALE_IMAGE" run -c /etc/telltale/telltale.toml >/dev/null
api=http://$(docker port "$id-telltale" 8053/tcp | head -1)/api/v1
retry curl -sf "$api/auth/status"

# The first admin, then the least powerful token that works.
setup=$(docker exec "$id-telltale" /usr/local/bin/telltale auth setup-token -c /etc/telltale/telltale.toml | tail -1)
csrf=$(curl -sf -c "$work/jar" -H 'Content-Type: application/json' "$api/auth/setup" \
  -d "{\"setupToken\":\"$setup\",\"username\":\"admin\",\"password\":\"only-for-this-test\"}" | jq -r .csrfToken)
new_token() {
  curl -sf -b "$work/jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' "$api/tokens" -d "$1" | jq -r .token
}
token=$(new_token '{"name":"external-dns","kind":"agent","scopes":["config:read","config:write:records"]}')

# Starts the webhook, with any extra docker options, and the endpoint source.
# ExternalDNS and the source share its network namespace, like containers of one pod.
start_webhook() {
  docker rm -f "$id-source" "$id-webhook" >/dev/null 2>&1 || true
  docker run -d --name "$id-webhook" --network "$id" -p 127.0.0.1::8080 --read-only --cap-drop ALL \
    -e TELLTALE_URL=http://telltale:8053 -e TELLTALE_TOKEN="$token" -e DOMAIN_FILTER=example.com -e LOG_LEVEL=debug \
    "$@" "$IMAGE" >/dev/null
  ops=http://$(docker port "$id-webhook" 8080/tcp | head -1)
  retry curl -sf "$ops/readyz"
  docker run -d --name "$id-source" --network "container:$id-webhook" -v "$work:/work:ro" \
    "$BUSYBOX_IMAGE" /work/source /work/endpoints.json >/dev/null
}

sync() {
  docker run --rm --network "container:$id-webhook" "$EXTERNAL_DNS_IMAGE" --once --source=connector \
    --connector-source-server=127.0.0.1:9999 --provider=webhook --registry=txt --txt-owner-id=e2e --txt-prefix='k8s.%{record_type}.' \
    --txt-wildcard-replacement=any --policy=sync --managed-record-types=A --managed-record-types=AAAA \
    --managed-record-types=CNAME --managed-record-types=MX --managed-record-types=SRV >"$work/sync.log" 2>&1 ||
    { cat "$work/sync.log"; fail "ExternalDNS failed"; }
}
unchanged() { grep -q "All records are already up to date" "$work/sync.log" || { cat "$work/sync.log"; fail "$1"; }; }
version() { curl -sf -b "$work/jar" -o /dev/null -w '%header{etag}' "$api/records"; }
records() {
  curl -sf -b "$work/jar" "$api/records" |
    jq -r --arg name "$1" '[.items[] | select(.name == $name) | .records[] | "\(.type) \(.value)"] | sort | join(", ")'
}
expect() { local got; got=$(records "$1"); [ "$got" = "$2" ] || fail "$1 has [$got], want [$2]"; pass "$1 has [$2]"; }
lookup() { docker run --rm --network "$id" "$BUSYBOX_IMAGE" nslookup "-type=$2" "$1" telltale 2>&1 || true; }

if [ "$scenario" = dnsweaver ]; then
# Two Docker hosts, a and b, that share one TelltaleDNS. Each has its own DNSWeaver and webhook.
domain=$scenario-$$.example.com # Other containers on this machine must not match.
start_host() { # name, address
  docker run -d --name "$id-hook-$1" --network "$id" --network-alias "hook-$1" --read-only --cap-drop ALL \
    -e MODE=dnsweaver -e DNSWEAVER_TARGETS="$2" -e WEBHOOK_ADDR=:8888 -e DOMAIN_FILTER=example.com \
    -e TELLTALE_URL=http://telltale:8053 -e TELLTALE_TOKEN="$token" "$IMAGE" >/dev/null
  docker run -d --name "$id-dnsweaver-$1" --network "$id" -v /var/run/docker.sock:/var/run/docker.sock:ro \
    -e DNSWEAVER_INSTANCE_ID="host-$1" -e DNSWEAVER_SOURCES=traefik -e DNSWEAVER_RECONCILE_INTERVAL=2s \
    -e DNSWEAVER_INSTANCES=telltale -e DNSWEAVER_TELLTALE_TYPE=webhook -e DNSWEAVER_TELLTALE_URL="http://hook-$1:8888" \
    -e DNSWEAVER_TELLTALE_RECORD_TYPE=A -e DNSWEAVER_TELLTALE_TARGET="$2" -e DNSWEAVER_TELLTALE_DOMAINS="*.$1.$domain" \
    "$DNSWEAVER_IMAGE" >/dev/null
}
start_app() { # name, hostname
  docker run -d --name "$id-app-$1" --network none --label traefik.enable=true \
    --label "traefik.http.routers.$1.rule=Host(\`$2\`)" "$BUSYBOX_IMAGE" sleep 600 >/dev/null
}
is() { [ "$(records "$1")" = "$2" ]; }
eventually() { for _ in $(seq 60); do is "$1" "$2" && { pass "$1 has [$2]"; return; }; sleep 0.5; done; expect "$1" "$2"; }
put() {
  curl -sf -o /dev/null -X PUT -b "$work/jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    "$api/records/$1" -d "{\"records\":[{\"type\":\"A\",\"value\":\"$2\"}]}"
}

put "taken.a.$domain" 192.0.2.50
start_app one "one.a.$domain"; start_app two "two.a.$domain"; start_app three "three.a.$domain"
start_app taken "taken.a.$domain"; start_app other "other.b.$domain"
start_host a 192.0.2.10
start_host b 192.0.2.20
eventually "one.a.$domain" "A 192.0.2.10"
eventually "two.a.$domain" "A 192.0.2.10"
eventually "three.a.$domain" "A 192.0.2.10"
eventually "other.b.$domain" "A 192.0.2.20"
records "_dnsweaver.other.b.$domain" | has instance=host-b || fail "host b didn't mark its name"
lookup "one.a.$domain" A | has 192.0.2.10 || fail "one.a.$domain doesn't resolve"
pass "a new container's name resolves"

docker rm -f "$id-app-one" >/dev/null
eventually "one.a.$domain" ""
eventually "_dnsweaver.one.a.$domain" ""
expect "two.a.$domain" "A 192.0.2.10"

docker stop -t 5 "$id-dnsweaver-a" >/dev/null
docker rm -f "$id-app-two" >/dev/null
docker start "$id-dnsweaver-a" >/dev/null
eventually "two.a.$domain" ""
pass "a container removed while DNSWeaver was down is cleaned up"

expect "taken.a.$domain" "A 192.0.2.50"
expect "three.a.$domain" "A 192.0.2.10"
expect "other.b.$domain" "A 192.0.2.20"
pass "names of others are left alone"

before=$(version)
sleep 5
[ "$(version)" = "$before" ] || fail "DNSWeaver keeps changing records when nothing happened"
pass "nothing is written when nothing changed"

docker stop -t 5 "$id-telltale" >/dev/null 2>&1; sleep 3
[ "$(docker inspect -f '{{.State.Running}}' "$id-hook-a" "$id-dnsweaver-a" | sort -u)" = true ] || fail "something exited while TelltaleDNS was down"
pass "nothing exits while TelltaleDNS is down"

if docker logs "$id-hook-b" 2>&1 | has Deleted; then fail "host b deleted something"; fi
pass "host b deleted nothing"
echo "PASS $scenario"
exit 0
fi

if [ "$scenario" = limits ]; then
start_webhook
# More names than TelltaleDNS accepts at once. A sync must stop before ExternalDNS
# loses patience, which would end its process, and later syncs must finish the job.
jq -n '[range(80) | {dnsName: "bulk\(.).example.com", recordType: "A", targets: ["192.0.2.5"]}]' >"$work/endpoints.json"
rounds=1
until (sync) >/dev/null 2>&1; do
  grep -q "soft error" "$work/sync.log" || { cat "$work/sync.log"; fail "ExternalDNS met an error it doesn't recover from"; }
  rounds=$((rounds + 1))
  [ "$rounds" -le 10 ] || fail "80 new names still aren't there after 10 syncs"
done
[ "$rounds" -gt 1 ] || fail "the write limit wasn't reached, so this test needs more names"
bulk=$(curl -sf -b "$work/jar" "$api/records" | jq '[.items[] | select(.name | startswith("bulk"))] | length')
[ "$bulk" = 80 ] || fail "$bulk of 80 names arrived"
sync
unchanged "the sync after 80 new names wasn't empty"
pass "80 new names arrive in $rounds syncs"
echo "PASS $scenario"
exit 0
fi

cat >"$work/endpoints.json" <<'JSON'
[
  {"dnsName": "example.com", "recordType": "A", "targets": ["192.0.2.77"]},
  {"dnsName": "app.example.com", "recordType": "A", "targets": ["192.0.2.1", "192.0.2.2"]},
  {"dnsName": "app.example.com", "recordType": "AAAA", "targets": ["2001:DB8::1"]},
  {"dnsName": "alias.example.com", "recordType": "CNAME", "targets": ["ingress.example.com"]},
  {"dnsName": "ingress.example.com", "recordType": "A", "targets": ["192.0.2.31"], "recordTTL": 120},
  {"dnsName": "*.wild.example.com", "recordType": "A", "targets": ["192.0.2.3"]},
  {"dnsName": "mail.example.com", "recordType": "MX", "targets": ["10 mx.example.com"]},
  {"dnsName": "_sip._udp.example.com", "recordType": "SRV", "targets": ["0 5 5060 pbx.example.com."]},
  {"dnsName": "fixed.example.com", "recordType": "A", "targets": ["192.0.2.1"]},
  {"dnsName": "outside.example.org", "recordType": "A", "targets": ["192.0.2.1"]}
]
JSON

before=$(version)
start_webhook -e DRY_RUN=true
pass "ready with an agent token limited to records"
sync
docker logs "$id-webhook" 2>&1 | has "Set app.example.com" || fail "the dry run planned nothing"
[ "$(version)" = "$before" ] || fail "the dry run changed the TelltaleDNS configuration"
expect app.example.com ""
pass "a dry run changes nothing"

start_webhook
sync
expect app.example.com "A 192.0.2.1, A 192.0.2.2, AAAA 2001:db8::1"
expect alias.example.com "CNAME ingress.example.com"
expect '*.wild.example.com' "A 192.0.2.3"
expect mail.example.com "MX 10 mx.example.com"
expect _sip._udp.example.com "SRV 0 5 5060 pbx.example.com."
expect fixed.example.com "A 192.0.2.99"
expect outside.example.org ""
expect example.com "A 192.0.2.77"

before=$(version)
sync
unchanged "the second sync wasn't empty"
[ "$(version)" = "$before" ] || fail "the second sync changed the TelltaleDNS configuration"
pass "the second sync changes nothing"

lookup alias.example.com A | has 192.0.2.31 || fail "alias.example.com doesn't lead to ingress.example.com's address"
pass "a CNAME to another local name resolves"
lookup x.wild.example.com A | has 192.0.2.3 || fail "the wildcard doesn't answer"
pass "a wildcard answers"
lookup k8s.a.app.example.com TXT | has 'text = "heritage=external-dns,' || fail "the ownership record isn't clean text: $(lookup k8s.a.app.example.com TXT)"
pass "ownership records are served without stray quotes"

# A record someone adds by hand must survive ExternalDNS changing the same name.
curl -sf -o /dev/null -X PUT -b "$work/jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
  "$api/records/app.example.com" -d '{"records":[{"type":"A","value":"192.0.2.1"},{"type":"A","value":"192.0.2.2"},
  {"type":"AAAA","value":"2001:db8::1"},{"type":"TXT","value":"by hand"}]}'
cat >"$work/endpoints.json" <<'JSON'
[
  {"dnsName": "app.example.com", "recordType": "A", "targets": ["192.0.2.7"]},
  {"dnsName": "alias.example.com", "recordType": "A", "targets": ["192.0.2.8"]}
]
JSON
sync
expect app.example.com "A 192.0.2.7, TXT by hand"
expect alias.example.com "A 192.0.2.8"
expect ingress.example.com ""
expect example.com ""
expect '*.wild.example.com' ""
expect fixed.example.com "A 192.0.2.99"
sync
unchanged "the sync after the changes wasn't empty"
pass "the sync after the changes is empty"

echo '[]' >"$work/endpoints.json"
sync
left=$(curl -sf -b "$work/jar" "$api/records" | jq -r '[.items[] | "\(.name)=\(.source)"] | sort | join(" ")')
[ "$left" = "app.example.com=api fixed.example.com=file" ] || fail "left behind: $left"
expect app.example.com "TXT by hand"

metrics=$(curl -sf "$ops/metrics")
grep -q 'telltaledns_webhook_api_request_duration_seconds_count{code="200",method="PUT"}' <<<"$metrics" || fail "no request metrics"
pass "metrics count API requests"
echo "PASS $scenario"
