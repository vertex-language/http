#!/bin/sh
# Runs the httpbench workloads with curl, one process per workload, so
# curl reuses its connection as a real program would. Start the Go server
# first (see README.md).
set -eu
CA=${VERTEX_BENCH_CA:-/tmp/vertex-bench-ca.pem}
H=http://127.0.0.1:18080
S=https://localhost:18443
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
head -c 1048576 /dev/zero | tr '\0' a > "$TMP/echo"

now() { perl -MTime::HiRes=time -e 'printf "%.6f\n", time'; }

# urls N URL: a curl config fetching URL N times into /dev/null
urls() {
    i=0
    : > "$TMP/cfg"
    while [ $i -lt "$1" ]; do
        printf 'url = "%s"\noutput = "/dev/null"\n' "$2" >> "$TMP/cfg"
        i=$((i + 1))
    done
}

rate() { # name n unit-size(0 = req/s) extra-curl-args...
    name=$1 n=$2 size=$3
    shift 3
    t0=$(now)
    curl -s --cacert "$CA" "$@" -K "$TMP/cfg"
    t1=$(now)
    if [ "$size" = 0 ]; then
        perl -e "printf \"%-36s %12.1f req/s\n\", '$name', $n / ($t1 - $t0)"
    else
        perl -e "printf \"%-36s %12.1f MB/s\n\", '$name', $n * $size / 1e6 / ($t1 - $t0)"
    fi
}

urls 4000 "$H/small";        rate "http small seq" 4000 0
urls 4000 "$H/headers";      rate "http headers seq" 4000 0
urls 50 "$H/blob/10m";       rate "http blob" 50 10485760
urls 50 "$H/chunked/10m";    rate "http chunked" 50 10485760
urls 200 "$H/echo";          rate "http echo 1m" 200 1048576 --data-binary "@$TMP/echo"
urls 2000 "$S/small";        rate "https small seq (reused)" 2000 0 --http1.1
urls 500 "$S/small";         rate "https small seq (fresh)" 500 0 --http1.1 --no-sessionid -H "Connection: close"
urls 5 "$S/blob/10m";        rate "https blob" 5 10485760 --http1.1
urls 20 "$S/echo";           rate "https echo 1m" 20 1048576 --http1.1 --data-binary "@$TMP/echo"
