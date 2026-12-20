// Benchmark client for `http.Client` (see ../README.md). Start the Go
// server first, then:
//
//     vertex run --release ./benches/httpbench            // every workload
//     vertex run --release ./benches/httpbench -- https   // names containing "https"
package main

import "http"
import { Client, Request, Response, StreamingResponse, BlockingStreamingResponse } from "http"
import { Bytes } from "bytes"
import { Reader, BlockingReader } from "io"
import { Instant, Duration } from "time"
import tls from "tls"
import "task"
import "env"

const HTTP: &static string = "http://127.0.0.1:18080"
const HTTPS: &static string = "https://localhost:18443"

func report(name: &string, value: float64, unit: &string) {
    println("{:<36} {:>12.1} {}", name, value, unit)
}

func secs(start: Instant) -> float64 {
    start.elapsed().asSecsF64()
}

async func seq(client: &Client, url: &string, n: uint) raises http.Error -> float64 {
    let start = Instant.now()
    var i: uint = 0
    while i < n {
        let res = client.get(url).await?
        assert(res.status().asUint16() == 200)
        i += 1
    }
    (n as float64) / secs(start)
}

func seqBlocking(client: &Client, url: &string, n: uint) raises http.Error -> float64 {
    let start = Instant.now()
    var i: uint = 0
    while i < n {
        let res = client.getBlocking(url)?
        assert(res.status().asUint16() == 200)
        i += 1
    }
    (n as float64) / secs(start)
}

async func par(client: &Client, url: &string, n: uint, width: uint) -> float64 {
    let start = Instant.now()
    var handles = Vec.new()
    var w: uint = 0
    while w < width {
        let c = client.clone()
        let u = string.from(url)
        let each = n / width
        handles.push(task.spawn(async {
            var i: uint = 0
            while i < each {
                let res = c.get(u.asStr()).await.unwrap()
                assert(res.status().asUint16() == 200)
                i += 1
            }
        }))
        w += 1
    }
    for h in handles {
        h.await
    }
    (n as float64) / secs(start)
}

async func download(client: &Client, url: &string, n: uint) raises http.Error -> float64 {
    let start = Instant.now()
    var total: uint = 0
    var i: uint = 0
    while i < n {
        total += client.get(url).await?.body().len()
        i += 1
    }
    (total as float64) / 1e6 / secs(start)
}

func downloadBlocking(client: &Client, url: &string, n: uint) raises http.Error -> float64 {
    let start = Instant.now()
    var total: uint = 0
    var i: uint = 0
    while i < n {
        total += client.getBlocking(url)?.body().len()
        i += 1
    }
    (total as float64) / 1e6 / secs(start)
}

async func streamed(client: &Client, url: &string, n: uint) raises http.Error -> float64 {
    var buf: Vec<uint8> = vec[0 as uint8; 65536]
    let start = Instant.now()
    var total: uint = 0
    var i: uint = 0
    while i < n {
        var res = client.sendStreaming(Request.get(url)?).await?
        loop {
            let got = try { res.read(buf.asMutSlice()).await? } except e {
                raise http.Error.fromString(http.ErrorKind.ConnectionClosed, format("{e}"))
            }
            if got == 0 { break }
            total += got
        }
        i += 1
    }
    (total as float64) / 1e6 / secs(start)
}

func streamedBlocking(client: &Client, url: &string, n: uint) raises http.Error -> float64 {
    var buf: Vec<uint8> = vec[0 as uint8; 65536]
    let start = Instant.now()
    var total: uint = 0
    var i: uint = 0
    while i < n {
        var res = client.sendStreamingBlocking(Request.get(url)?)?
        loop {
            let got = try { res.readBlocking(buf.asMutSlice())? } except e {
                raise http.Error.fromString(http.ErrorKind.ConnectionClosed, format("{e}"))
            }
            if got == 0 { break }
            total += got
        }
        i += 1
    }
    (total as float64) / 1e6 / secs(start)
}

async func upload(client: &Client, url: &string, body: &Bytes, n: uint) raises http.Error -> float64 {
    let start = Instant.now()
    var i: uint = 0
    while i < n {
        let res = client.post(url, body.clone()).await?
        assertEq(res.text()?.asStr(), format("{}", body.len()).asStr())
        i += 1
    }
    ((body.len() * n) as float64) / 1e6 / secs(start)
}

func wanted(filters: &Vec<string>, name: &string) -> bool {
    if filters.isEmpty() {
        return true
    }
    for f in filters.iter() {
        if name.contains(f.asStr()) {
            return true
        }
    }
    false
}

@allow(blockingInAsync)
async func main() raises http.Error {
    let args = env.args()
    var filters: Vec<string> = Vec.new()
    var a: uint = 1
    while a < args.len() {
        filters.push(args[a].clone())
        a += 1
    }
    let caPath = match env.get("VERTEX_BENCH_CA") {
        Some(p) => p
        None => string.from("/tmp/vertex-bench-ca.pem")
    }

    let plain = Client.new()
    let small = format("{HTTP}/small")
    let headers = format("{HTTP}/headers")
    let blob = format("{HTTP}/blob/10m")
    let chunked = format("{HTTP}/chunked/10m")
    let echo = format("{HTTP}/echo")
    let echoBody = Bytes.fromVec(vec[97 as uint8; 1024 * 1024])

    // Warm up: the first transfers in a process pay for page faults and
    // cold caches, which would make whichever workload runs first look slow.
    let _ = download(&plain, blob.asStr(), 3).await?
    let _ = download(&plain, chunked.asStr(), 3).await?

    if wanted(&filters, "http small seq") { report("http small seq", seq(&plain, small.asStr(), 20000).await?, "req/s") }
    if wanted(&filters, "http small seq blocking") { report("http small seq blocking", seqBlocking(&plain, small.asStr(), 20000)?, "req/s") }
    if wanted(&filters, "http small x16") { report("http small x16", par(&plain, small.asStr(), 64000, 16).await, "req/s") }
    if wanted(&filters, "http headers seq") { report("http headers seq", seq(&plain, headers.asStr(), 20000).await?, "req/s") }
    if wanted(&filters, "http blob buffered") { report("http blob buffered", download(&plain, blob.asStr(), 50).await?, "MB/s") }
    if wanted(&filters, "http blob buffered blocking") { report("http blob buffered blocking", downloadBlocking(&plain, blob.asStr(), 50)?, "MB/s") }
    if wanted(&filters, "http blob streamed") { report("http blob streamed", streamed(&plain, blob.asStr(), 50).await?, "MB/s") }
    if wanted(&filters, "http blob streamed blocking") { report("http blob streamed blocking", streamedBlocking(&plain, blob.asStr(), 50)?, "MB/s") }
    if wanted(&filters, "http chunked buffered") { report("http chunked buffered", download(&plain, chunked.asStr(), 50).await?, "MB/s") }
    if wanted(&filters, "http chunked buffered blocking") { report("http chunked buffered blocking", downloadBlocking(&plain, chunked.asStr(), 50)?, "MB/s") }
    if wanted(&filters, "http chunked streamed") { report("http chunked streamed", streamed(&plain, chunked.asStr(), 50).await?, "MB/s") }
    if wanted(&filters, "http chunked streamed blocking") { report("http chunked streamed blocking", streamedBlocking(&plain, chunked.asStr(), 50)?, "MB/s") }
    if wanted(&filters, "http echo 1m") { report("http echo 1m", upload(&plain, echo.asStr(), &echoBody, 200).await?, "MB/s") }

    var anyHttps = wanted(&filters, "https")
    for f in filters.iter() {
        if f.contains("https") {
            anyHttps = true
        }
    }
    if !anyHttps {
        return
    }
    let started = Instant.now()
    let roots = tls.RootStore.system()
    if wanted(&filters, "https root load") { report("https root load (system)", secs(started) * 1000.0, "ms") }
    let _ = roots.len()

    let ca = try { tls.RootStore.fromPemFile(caPath.asStr())? } except e {
        raise http.Error.fromString(http.ErrorKind.ConnectionClosed, format("can't read {caPath}: {e}"))
    }
    let secure = Client.new().withTls(tls.ClientConfig.new().withRoots(ca.clone()))
    let sSmall = format("{HTTPS}/small")
    let sBlob = format("{HTTPS}/blob/10m")
    let sEcho = format("{HTTPS}/echo")
    if wanted(&filters, "https small seq") { report("https small seq", seq(&secure, sSmall.asStr(), 10000).await?, "req/s") }
    let freshCount: uint = match env.get("FRESH_COUNT") {
        Some(c) => c.parse().unwrapOr(500)
        None => 500
    }
    let fresh = Client.new().withPool(false).withTls(tls.ClientConfig.new().withRoots(ca.clone()))
    if wanted(&filters, "https small seq fresh") { report("https small seq (fresh)", seq(&fresh, sSmall.asStr(), freshCount).await?, "req/s") }
    let freshX = Client.new().withPool(false).withTls(tls.ClientConfig.new().withRoots(ca.clone()).withGroups(&[tls.Group.X25519]))
    if wanted(&filters, "https small seq fresh x25519") { report("https small seq (fresh, X25519)", seq(&freshX, sSmall.asStr(), freshCount).await?, "req/s") }
    if wanted(&filters, "https small x16") { report("https small x16", par(&secure, sSmall.asStr(), 32000, 16).await, "req/s") }
    if wanted(&filters, "https blob buffered") { report("https blob buffered", download(&secure, sBlob.asStr(), 5).await?, "MB/s") }
    if wanted(&filters, "https echo 1m") { report("https echo 1m", upload(&secure, sEcho.asStr(), &echoBody, 20).await?, "MB/s") }
}
