#!/usr/bin/env bash
# Run the actual verified daemon against isolated configs, a fixture clock and
# offline network tools. BISTU_TEST_LUA can name a Lua 5.1 interpreter for DoH.
set -eu
export PATH=/usr/bin:/bin
here=$(cd "$(dirname "$0")" && pwd)
src="$here/../bistu_auth.sh"
MOCK=$(mktemp -d "$here/verified-case.XXXXXX")
export MOCK
case "$MOCK" in "$here"/verified-case.??????) ;; *) exit 2;; esac
pid=''
stop_daemon() {
    if [ -n "$pid" ]; then
        kill -TERM "$pid" 2>/dev/null || :
        wait "$pid" || :
        pid=''
    fi
}
cleanup() {
    stop_daemon
    rm -rf -- "$MOCK"
}
trap cleanup EXIT
fail() {
    echo "FAIL $*" >&2
    tail -n 25 "$MOCK"/daemon.log "$MOCK"/calls "$MOCK"/trace "$MOCK"/waits 2>/dev/null >&2 || :
    exit 1
}
pass() { echo "PASS $*"; }
mkdir "$MOCK/bin"
cd "$MOCK"
sed -e 's|/etc/bistu_auth.conf|$MOCK/conf|g' -e 's|</proc/uptime|<"$MOCK/uptime"|g' \
    -e 's|/etc/bistu_auth.dns|$MOCK/pool|g' -e 's|/usr/lib/bistu-auth/doh.lua|$MOCK/doh.lua|g' "$src" >daemon
cp "$here/../bistu_auth_doh.lua" doh.lua
grep -q 'CONFIG_FILE=.*MOCK.*/conf' daemon || fail 'config fixture substitution missing'
grep -q 'read .*MOCK/uptime' daemon || fail 'clock fixture substitution missing'
cat >conf <<'CONF'
BISTU_USER=offline_fixture
BISTU_PASS=synthetic_offline_password
LOGIN_SCHEME=verified
CAMPUS_INTERFACE=campus_wired
TEST_URL=http://canary.invalid/status
CONF
chmod 600 conf
cat >bin/ls <<'STUB'
#!/bin/sh
case "$1:$2" in
    -ldn:"$MOCK/conf"|-ld:"$MOCK/conf") echo '-rw------- 1 0 0 123 Jan 1 00:00 fixture';;
    -ldn:"$MOCK/pool") echo '-rw-r--r-- 1 0 0 123 Jan 1 00:00 fixture';;
    *) exec /usr/bin/ls "$@";;
esac
STUB
cat >bin/ubus <<'STUB'
#!/bin/sh
echo "netifd $*" >>"$MOCK/calls"
[ "$*" = '-t 4 call network.interface.campus_wired status' ] || exit 70
case "$(cat "$MOCK/net")" in
    down) printf '%s\n' '{"up":false,"l3_device":"campus0.20","ipv4-address":[{"address":"192.0.2.40"}]}' ;;
    up) printf '{"up":true,"l3_device":"%s","ipv4-address":[{"address":"192.0.2.40"}]}\n' "$(cat "$MOCK/device")" ;;
    noaddr) printf '%s\n' '{"up":true,"l3_device":"campus0.20","ipv4-address":[]}' ;;
    missing) exit 4 ;;
esac
STUB
cat >bin/jsonfilter <<'STUB'
#!/bin/sh
if [ "$1" = '-e' ]; then
    doc=$(cat)
    case "$doc:$2" in
        '{"result":1}':@.result) printf '1\n';;
        '{"result":0,"msg":"2"}':@.result) printf '0\n';;
        '{"result":0,"msg":"2"}':@.msg) printf '2\n';;
        *) exit 1;;
    esac
    exit 0
fi
[ "$1" = '-s' ] && [ "$3" = '-e' ] || exit 70
case "$4" in
    '@.up') printf '%s' "$2" | sed -n 's/.*"up":\([a-z]*\).*/\1/p' ;;
    '@.l3_device') printf '%s' "$2" | sed -n 's/.*"l3_device":"\([^"]*\)".*/\1/p' ;;
    '@["ipv4-address"][0].address') printf '%s' "$2" | sed -n 's/.*"address":"\([^"]*\)".*/\1/p' ;;
    '@["dns-server"][*]') cat "$MOCK/advertised_dns" ;;
    *) exit 70 ;;
esac
STUB
cat >bin/ip <<'STUB'
#!/bin/sh
echo "ip $*" >>"$MOCK/calls"
read -r dev <"$MOCK/device"
read -r gateway <"$MOCK/gateway"
case "$*" in
    "link show dev $dev") echo 'link/ether 02:00:00:00:01:20' ;;
    '-4 route get '*" from 192.0.2.40")
        [ ! -f "$MOCK/backup_route" ] || dev=backup0
        echo "$4 via $gateway dev $dev src 192.0.2.40" ;;
    '-6 route get '*" oif $dev"|'-6 route get '*' from 2001:db8::40')
        echo "$4 dev $dev src 2001:db8::40" ;;
    *) echo 'unexpected route or interface selection' >>"$MOCK/violation"; exit 70 ;;
esac
STUB
cat >bin/dig <<'STUB'
#!/bin/sh
read -r host <"$MOCK/dns_host"
server='' src='' port='' tls=0 tls_ca='' tls_host='' question=0 previous=''
for arg in "$@"; do
    case "$previous" in -b) src=$arg ;; -p) port=$arg ;; esac
    case "$arg" in
        @*) server=${arg#@} ;; "$host.") question=1 ;;
        +tls) tls=1 ;; +tls-ca=*) tls_ca=${arg#*=} ;; +tls-hostname=*) tls_host=${arg#*=} ;;
    esac
    previous=$arg
done
case "$server" in *:*) expected_src=2001:db8::40 ;; *) expected_src=192.0.2.40 ;; esac
if [ "$src:$question" != "$expected_src:1" ]; then echo 'wrong DNS source or question' >>"$MOCK/violation"; exit 70; fi
case "$tls:$port:$tls_ca:$tls_host" in
    '0:::') proto=plain ;;
    '1:853:/etc/ssl/certs/ca-certificates.crt:dot.fixture.invalid') proto=tls ;;
    *) echo 'wrong DoT validation' >>"$MOCK/violation"; exit 70 ;;
esac
echo "primary $proto $server" >>"$MOCK/trace"
while read -r ip protocol reply; do
    if [ "$ip:$protocol" = "$server:$proto" ]; then
        [ "$reply" != fail ] || exit 9
        printf 'alias.fixture.invalid.\n%s\n' "$reply"
        exit 0
    fi
done <"$MOCK/answers"
echo 'unexpected upstream DNS request' >>"$MOCK/violation"
exit 70
STUB
cat >bin/nslookup <<'STUB'
#!/bin/sh
echo "dns $*" >>"$MOCK/calls"
echo client >>"$MOCK/trace"
if [ "$#" != 3 ] || [ "$1" != -type=A ] || [ "$2" != "$(cat "$MOCK/dns_host")" ] || [ "$3" != 127.0.0.1 ]; then
    echo 'unexpected DNS query' >>"$MOCK/violation"; exit 70
fi
printf 'Server: 127.0.0.1\nAddress: 127.0.0.1:53\n\n'
mode=$(cat "$MOCK/dns")
case "$mode" in
    empty) exit 0 ;;
    failed) printf 'Name: %s\nAddress: 192.0.2.83\n' "$2"; exit 1 ;;
esac
printf 'Non-authoritative answer:\n%s canonical name = fixture.invalid\nName: fixture.invalid\n' "$2"
case "$mode" in
    good) printf 'Address: 192.0.2.83\n' ;;
    numbered) printf 'Address 1: 192.0.2.83 fixture.invalid\n' ;;
    malformed) printf 'Address: 192.0.2.999\n' ;;
    loopback) printf 'Address: 127.0.0.2\n' ;;
    zero) printf 'Address: 0.0.0.0\n' ;;
    *) exit 70 ;;
esac
STUB
cat >bin/curl <<'STUB'
#!/bin/sh
scope='' interface='' host='' resolve='' proto='' scope_value='' previous=''
body='' outfile='' accept=0 content=0 ca='' auth=0
login=0; userfield=0; macfield=0; insecure=0; ipv4=0; http_fail=0
probe_auth=0; follow=0; headers=0; timeout=''; limit=''
for arg in "$@"; do
    case "$previous" in
        --noproxy) scope_value="$arg";;
        --interface) interface="$arg";;
        --resolve) resolve="$arg";;
        --proto) proto="$arg";;
        -m) timeout="$arg";;
        --max-filesize) limit="$arg";;
        --cacert) ca="$arg";;
        --data-binary) body="$arg";;
        -o) outfile="$arg";;
    esac
    case "$arg" in
        https://*/drcom/login) host="$arg"; login=1;;
        https://doh.fixture.invalid/dns-query) scope=doh; host="$arg";;
        http://canary.invalid/status|http://captive.apple.com/hotspot-detect.html|http://canary.invalid:8080/status) scope=probe; host="$arg";;
        -u|--user|--data-urlencode|-d|--form|-F|*offline_fixture*|*synthetic_offline_password*) auth=1; probe_auth=1;;
        --data*) probe_auth=1;;
        'Accept: application/dns-message') accept=1;;
        'Content-Type: application/dns-message') content=1;;
        -L|--location|--location-trusted) follow=1;;
        -i|--include) headers=1;;
        v4ip=192.0.2.40) userfield=1;;
        mac=020000000120) macfield=1;;
        -k|--insecure) insecure=1;;
        -4) ipv4=1;;
        --fail) http_fail=1;;
    esac
    previous="$arg"
done
check() { if ! "$@"; then echo 'unexpected curl options' >>"$MOCK/violation"; exit 70; fi; }
check test "$scope_value" = '*'
if [ "$scope" = doh ]; then
    check test "$1:$insecure:$follow:$auth:$accept:$content:$proto:$limit" = '-q:0:0:0:1:1:=https:65535'
    check test "$interface" = "if!$(cat "$MOCK/device")"
    check test "$ca" = /etc/ssl/certs/ca-certificates.crt
    check test "$resolve" = 'doh.fixture.invalid:443:[2001:db8::53]'
    check cmp -s "${body#@}" "$MOCK/doh-query"
    echo "primary https 2001:db8::53" >>"$MOCK/trace"
    cp "$MOCK/doh-response" "$outfile"
    cat "$MOCK/doh-meta"
    exit 0
fi
check test "$interface:$ipv4" = "if!$(cat "$MOCK/device"):1"
if [ "$login" = 1 ]; then
    check test "$http_fail" = 1
    check test "$userfield:$macfield:$insecure:$proto" = '1:1:0:=https'
    case "$host:$resolve" in
        https://lan.bistu.edu.cn/drcom/login:lan.bistu.edu.cn:443:10.144.0.3) ;;
        https://wlan.bistu.edu.cn/drcom/login:wlan.bistu.edu.cn:443:10.144.49.2) ;;
        *) echo 'wrong portal/resolve' >>"$MOCK/violation"; exit 70;;
    esac
    cat >/dev/null
    printf 'login %s %s\n' "$host" "$(cat "$MOCK/uptime")" >>"$MOCK/calls"
    case "$(cat "$MOCK/reply")" in
        accept) echo online204 >"$MOCK/page"; echo 'dr1001({"result":1})';;
        deny) echo 'dr1001({"result":0,"msg":"2"})';;
        transport) exit 28;;
        unknown) echo 'service temporarily unavailable';;
    esac
    exit 0
fi
check test "$scope" = probe
check test "$1:$probe_auth:$follow:$headers:$limit:$proto" = '-q:0:0:1:32768:=http,https'
case "$timeout" in 1|2|3|4|5) ;; *) check false ;; esac
authority=${host#*://}; authority=${authority%%/*}
case "$authority" in *:*) ;; *) authority="$authority:80" ;; esac
case "$resolve" in
    "") tier=system ;;
    "$authority:192.0.2.83") tier=client ;;
    "$authority:198.51.100.74") tier=primary ;;
    *) echo 'wrong probe URL or --resolve' >>"$MOCK/violation"; exit 70 ;;
esac
echo "http $tier" >>"$MOCK/trace"
page=$(cat "$MOCK/page")
if [ -f "$MOCK/page-$tier" ]; then read -r page <"$MOCK/page-$tier"; fi
echo "probe $page $interface" >>"$MOCK/calls"
case "$page" in
    dns-*)
        [ -n "$resolve" ] || exit 6
        page=${page#dns-}
        ;;
esac
case "$page" in
    online204) printf 'HTTP/1.1 204 No Content\r\n\r\n';;
    apple) printf 'HTTP/1.1 200 OK\r\nHeader: ok\r\n\r\n<HTML><BODY>Success</BODY></HTML>\n';;
    plain) printf 'HTTP/1.1 200 OK\r\n\r\nsuccess\n';;
    unknown200) printf 'HTTP/1.1 200 OK\r\nX-State: Success\r\n\r\nUnrelated page\n';;
    timeout) exit 28;;
    connect) exit 7;;
    unresolved) exit 6;;
    unavailable) printf 'HTTP/1.1 503 Unavailable\r\n\r\n';;
    foreign) printf 'HTTP/1.1 302 Found\r\nLocation: https://guest.invalid/login\r\n\r\n';;
    lan) printf 'HTTP/1.1 302 Found\r\nLocation: http://lan.bistu.edu.cn/\r\n\r\n';;
    wlan) printf 'HTTP/1.1 307 Redirect\r\nLocation: http://10.144.49.2/\r\n\r\n';;
    *) exit 70;;
esac
STUB
cat >bin/sleep <<'STUB'
#!/bin/sh
if [ "$1" = 6 ]; then exit 0; fi
printf '%s\n' "$1" >>"$MOCK/waits"
exec /bin/sleep 40
STUB
printf '#!/bin/sh\nexit 0\n' >bin/logger
chmod +x bin/*
export PATH="$MOCK/bin:/usr/bin:/bin"
echo up >net
echo campus0.20 >device
echo canary.invalid >dns_host
echo empty >dns
echo 192.0.2.1 >gateway
: >advertised_dns
: >answers
: >trace
echo 100.00 >uptime
echo accept >reply
: >calls
: >waits
count() { grep -c "^$1" calls || :; }
verify() { [ ! -f violation ] || fail "$(cat violation)"; }
run_once() {
    local expected=$1 flag=$2 actual=0
    /bin/sh ./daemon "$flag" >last.out 2>last.err || actual=$?
    [ "$actual" = "$expected" ] || fail "$flag expected=$expected actual=$actual $(cat last.out last.err)"
    verify
}
for row in 'online204 0 ONLINE' 'apple 0 ONLINE' 'plain 0 ONLINE' 'unknown200 13 INCONCLUSIVE' 'timeout 13 INCONCLUSIVE' 'unavailable 13 INCONCLUSIVE' 'foreign 11 NOT_CAMPUS' 'lan 12 NEED_LOGIN'; do
    read -r mode expected state <<<"$row"
    echo "$mode" >page
    : >calls
    run_once "$expected" --status-json
    grep -q "\"state\":\"$state\"" last.out || fail "$mode returned wrong status"
    [ "$(count probe):$(count dns):$(count login)" = '1:1:0' ] || fail "$mode was not a single read-only check"
    grep -q '"dns_tier":"system"' last.out || fail "$mode did not use system DNS after empty client DNS"
done
pass '204, Apple and plain success recognized; unfamiliar 200, timeout, 503, foreign redirect and campus redirect classified without credentials'
for state in down noaddr missing; do
    echo "$state" >net
    : >calls
    run_once 1 --once
    [ "$(count probe):$(count login)" = '0:0' ] || fail "$state queried a network"
done
run_once 10 --status-json
grep -q '"dns_tier":"none"' last.out || fail 'missing interface reported a DNS lookup'
[ "$(count dns):$(count probe):$(count login)" = '0:0:0' ] || fail 'missing interface contacted a network'
pass 'campus netifd down, missing IPv4 or unavailable interface never uses F50/default route'
echo up >net
for mode in lan wlan; do
    echo "$mode" >page
    : >calls
    run_once 0 --once
    [ "$(count login):$(count probe)" = '1:2' ] || fail "$mode login or post-login validation"
done
pass 'validated campus redirections use matching TLS host/IP, campus L3 device, IP and MAC; success requires independent post-login check'
for row in 'foreign 2' 'unknown200 4' 'timeout 4'; do
    read -r mode expected <<<"$row"; echo "$mode" >page; : >calls
    run_once "$expected" --once
    [ "$(count login)" = 0 ] || fail "$mode submitted a login"
done
pass 'foreign portal, uncertain page and offline timeout never submit credentials on --once'
start_daemon() {
    echo 100.00 >uptime; echo lan >page; echo "$1" >reply
    : >calls; : >waits
    /bin/sh ./daemon --daemon >daemon.log 2>&1 &
    pid=$!
}
await_wait() {
    local index=$1 expected=$2 got
    for ((i=0;i<100;i++)); do
        got=$(sed -n "${index}p" waits)
        if [ -n "$got" ]; then
            [ "$got" = "$expected" ] || fail "wait $index expected=$expected got=$got"
            verify
            return 0
        fi
        kill -0 "$pid" 2>/dev/null || fail 'daemon stopped early'
        /bin/sleep 0.04
    done
    fail "waiting for deadline $index timed out"
}
wake() { echo "$1.00" >uptime; kill -USR1 "$pid"; }
start_daemon deny
await_wait 1 3600
wake 135; await_wait 2 3600
wake 7400; await_wait 3 3600
[ "$(count login)" = 1 ] || fail 'rejected login repeated'
stop_daemon
pass 'one explicit denial blocks all submissions after repeated real SIGUSR1 and an elapsed hour'
start_daemon transport
await_wait 1 60
wake 120; await_wait 2 40
wake 159; await_wait 3 1
[ "$(count login)" = 1 ] || fail 'event skipped first cooldown'
wake 160; await_wait 4 120
wake 270; await_wait 5 10
[ "$(count login)" = 2 ] || fail 'event skipped second cooldown'
wake 280; await_wait 6 240
wake 520; await_wait 7 480
wake 1000; await_wait 8 900
wake 1900; await_wait 9 900
[ "$(count login)" = 6 ] || fail 'expected six transient attempts'
echo accept >reply
wake 2800; await_wait 10 180
[ "$(count login):$(count probe)" = '7:8' ] || fail 'recovery did not verify connection'
wake 2801; await_wait 11 2
wake 2802; await_wait 12 1
[ "$(count probe)" = 8 ] || fail 'multiple events in debounce window caused duplicate checks'
wake 2803; await_wait 13 180
[ "$(count login):$(count probe)" = '7:9' ] || fail 'a wake after debounce failed to check once'
stop_daemon
pass 'real events cannot skip monotonic 60,120,240,480,900-second cooldowns; 900-second cap and recovery verified'
pass 'two real USR1 events inside 3 seconds coalesce; next eligible event performs one read-only check'
verify

# The primary pool is absent in the original scenarios. A valid client answer
# now precedes system DNS, and an inconclusive pinned HTTP request falls back.
echo 'TEST_URL=' >>conf
echo eth0 >device
echo captive.apple.com >dns_host
dns_status() {
    local page_mode=$1 dns_mode=$2 expected=$3 state=$4 probes=$5 lookups=$6
    echo "$page_mode" >page
    echo "$dns_mode" >dns
    : >calls
    run_once "$expected" --status-json
    grep -q "\"state\":\"$state\"" last.out || fail "$page_mode/$dns_mode returned wrong status"
    [ "$(count probe):$(count dns):$(count login)" = "$probes:$lookups:0" ] || fail "$page_mode/$dns_mode unexpected probe, DNS or login count"
}
dns_status dns-apple good 0 ONLINE 1 1
dns_status dns-lan numbered 12 NEED_LOGIN 1 1
grep -q '"gateway":"10.144.0.3"' last.out || fail 'DNS recovery selected wrong portal'
dns_status dns-foreign good 11 NOT_CAMPUS 1 1
dns_status dns-timeout good 13 INCONCLUSIVE 2 1
dns_status dns-unresolved good 13 INCONCLUSIVE 2 1
for dns_mode in failed empty malformed loopback zero; do
    dns_status dns-apple "$dns_mode" 13 INCONCLUSIVE 1 1
done
for page_mode in timeout connect; do
    dns_status "$page_mode" good 13 INCONCLUSIVE 2 1
done
for row in 'dns-foreign good 2 1' 'dns-apple empty 4 1' 'dns-timeout good 4 2'; do
    read -r page_mode dns_mode expected probes <<<"$row"
    echo "$page_mode" >page; echo "$dns_mode" >dns; : >calls
    run_once "$expected" --once
    [ "$(count probe):$(count dns):$(count login)" = "$probes:1:0" ] || fail "$page_mode/$dns_mode attempted an unexpected request"
done
echo dns-lan >page; echo good >dns; echo accept >reply; : >calls
run_once 0 --once
[ "$(count probe):$(count dns):$(count login)" = '2:2:1' ] || fail 'DNS recovery did not recheck connectivity after login'
grep -q '^login https://lan.bistu.edu.cn/drcom/login ' calls || fail 'DNS recovery used wrong login portal'
echo 'TEST_URL=http://canary.invalid:8080/status' >>conf
echo canary.invalid >dns_host
dns_status dns-online204 good 0 ONLINE 1 1
pass 'missing pool, local A answers, invalid addresses, HTTP errors, explicit URL ports and independent post-login probes'

expect_trace() {
    local expected
    expected=$(printf '%s\n' "$@")
    [ "$(cat trace)" = "$expected" ] || fail "wrong query/HTTP order, expected $expected"
}
tier_status() {
    local rc=$1 state=$2 tier=$3
    : >trace; : >calls
    run_once "$rc" --status-json
    grep -q "\"state\":\"$state\"" last.out && grep -q "\"dns_tier\":\"$tier\"" last.out || fail "expected $state/$tier"
    [ "$(count login)" = 0 ] || fail 'status submitted credentials'
}
echo 192.0.2.53 >pool
echo '192.0.2.53 plain 198.51.100.74' >answers
echo good >dns
echo online204 >page
tier_status 0 ONLINE primary
expect_trace 'primary plain 192.0.2.53' 'http primary'
echo timeout >page-primary
tier_status 0 ONLINE client
expect_trace 'primary plain 192.0.2.53' 'http primary' client 'http client'
echo unavailable >page-client
tier_status 0 ONLINE system
expect_trace 'primary plain 192.0.2.53' 'http primary' client 'http client' 'http system'
echo foreign >page-primary; : >trace; : >calls
run_once 2 --once
expect_trace 'primary plain 192.0.2.53' 'http primary'
[ "$(count login)" = 0 ] || fail 'foreign primary redirect caused submission'
echo timeout >page-primary; echo unknown200 >page-client; echo unresolved >page
: >trace; : >calls; run_once 4 --once
expect_trace 'primary plain 192.0.2.53' 'http primary' client 'http client' 'http system'
[ "$(count login)" = 0 ] || fail 'inconclusive DNS tiers caused submission'
rm -f page-primary page-client
echo online204 >page
echo '192.0.2.53 plain fail' >answers
tier_status 0 ONLINE client
expect_trace 'primary plain 192.0.2.53' client 'http client'
pass 'primary, client and system ordered; pinned HTTP failure retries the next tier; foreign and unconfirmed networks never receive credentials'

echo '10.145.214.107 via=10.152.64.1' >pool
echo '10.145.214.107 plain 198.51.100.74' >answers
tier_status 0 ONLINE client
expect_trace client 'http client'
echo 10.152.64.1 >gateway
tier_status 0 ONLINE primary
expect_trace 'primary plain 10.145.214.107' 'http primary'
echo 192.0.2.1 >gateway; echo 10.145.214.107 >advertised_dns
tier_status 0 ONLINE primary
expect_trace 'primary plain 10.145.214.107' 'http primary'
: >advertised_dns; touch backup_route
echo 192.0.2.53 >pool
tier_status 0 ONLINE client
expect_trace client 'http client'
rm -f backup_route
pass 'campus DNS requires the expected gateway or advertised address and source routing must select the campus device'

echo 'tls://dot.fixture.invalid 2001:db8::53' >pool
echo '2001:db8::53 tls 198.51.100.74' >answers
tier_status 0 ONLINE primary
expect_trace 'primary tls 2001:db8::53' 'http primary'
pass 'IPv6 DoT uses a numeric server, selected source, explicit certificate trust and expected TLS name'

if [ -n "${BISTU_TEST_LUA:-}" ]; then
    cat >bin/lua <<'STUB'
#!/usr/bin/env bash
if [[ $BISTU_TEST_LUA == *.exe && $2 == decode ]]; then
    # A native Windows Lua prints CRLF. Match the router's POSIX text stdout.
    set -o pipefail
    "$BISTU_TEST_LUA" "$@" | tr -d '\r'
else
    exec "$BISTU_TEST_LUA" "$@"
fi
STUB
    chmod +x bin/lua
fi
if command -v lua >/dev/null 2>&1; then
    echo 'https://doh.fixture.invalid/dns-query 2001:db8::53' >pool
    printf '\000\000\001\000\000\001\000\000\000\000\000\000\006canary\007invalid\000\000\001\000\001' >doh-query
    printf '\000\000\201\200\000\001\000\001\000\000\000\000\006canary\007invalid\000\000\001\000\001\300\014\000\001\000\001\000\000\000\074\000\004\306\063\144\112' >doh-response
    echo '200 application/dns-message' >doh-meta
    tier_status 0 ONLINE primary
    expect_trace 'primary https 2001:db8::53' 'http primary'
    for meta in '403 application/dns-message' '200 text/html'; do
        echo "$meta" >doh-meta
        tier_status 0 ONLINE client
        expect_trace 'primary https 2001:db8::53' client 'http client'
    done
    echo '200 application/dns-message' >doh-meta; echo '<html>portal</html>' >doh-response
    tier_status 0 ONLINE client
    expect_trace 'primary https 2001:db8::53' client 'http client'
    pass 'IPv6 DoH pinned SNI/HTTP hostname, binary POST, CA validation and fallback after HTTP errors or malformed DNS replies'
else
    echo 'SKIP DoH transport fixture (set BISTU_TEST_LUA or install lua)'
fi
