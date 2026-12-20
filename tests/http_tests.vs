package http_tests

import "http"
import {
    Client, Request, Response, Method, StatusCode, HeaderMap, Url, Version,
    ErrorKind, BodyMode, ChunkDecoder, DEFAULT_MAX_BODY_BYTES,
    parseRequestHead, parseResponseHead, encodeChunked,
    serveConnection, serveWithShutdown, sendOverWithBuffer, serveTlsListener,
    Upgraded, upgradeOver, Redirects, ContentRange, sendStreamingOver,
} from "http"
import { Bytes, ByteBuffer } from "bytes"
import { Reader, Writer, BlockingReader } from "io"
import { TcpListener, TcpStream } from "net"
import { Duration } from "time"
import "io"
import "future"
import "task"
import "thread"
import "channel"
import tls from "tls"
import { Url as WebUrl } from "url"
import testing from "tls/testing"
import x509 from "crypto/x509"
import { Arc } from "sync"
import { AtomicUint, Ordering } from "sync/atomic"

// --- 1. Sans-I/O unit tests ---

@test
func urlParsingAndRedirectResolution() {
    let u = Url.parse("http://example.com:8080/api/v1/items?limit=10#top").unwrap()
    assertEq(u.scheme(), "http")
    assertEq(u.host(), "example.com")
    assertEq(u.effectivePort(), 8080)
    assertEq(u.path(), "/api/v1/items")
    assertEq(u.query(), Some("limit=10"))
    assertEq(u.requestTarget().asStr(), "/api/v1/items?limit=10")
    assertEq(u.hostHeader().asStr(), "example.com:8080")

    let v6 = Url.parse("http://[::1]:9000/ping").unwrap()
    assertEq(v6.host(), "::1")
    assertEq(v6.socketAddress().asStr(), "[::1]:9000")
    assertEq(v6.hostHeader().asStr(), "[::1]:9000")

    let defPort = Url.parse("http://example.com").unwrap()
    assertEq(defPort.effectivePort(), 80)
    assertEq(defPort.path(), "/")
    assertEq(defPort.hostHeader().asStr(), "example.com")

    let r1 = u.resolve("/other?x=1").unwrap()
    assertEq(format("{r1}").asStr(), "http://example.com:8080/other?x=1")
    let r2 = u.resolve("next").unwrap()
    assertEq(format("{r2}").asStr(), "http://example.com:8080/api/v1/next")
    let r3 = u.resolve("http://other.test/ok").unwrap()
    assertEq(format("{r3}").asStr(), "http://other.test/ok")
    assertEq(Url.parse("ftp://bad").unwrapErr().kind(), ErrorKind.UnsupportedScheme)

    // Parsed by the `url` package, as browsers parse them.
    let r4 = u.resolve("../../root.txt").unwrap()
    assertEq(format("{r4}").asStr(), "http://example.com:8080/root.txt")
    let r5 = u.resolve("//cdn.test/a b?q=é").unwrap()
    assertEq(format("{r5}").asStr(), "http://cdn.test/a%20b?q=%C3%A9")
    let enc = Url.parse("HTTPS://Example.COM:443/./a/../b c").unwrap()
    assertEq(format("{enc}").asStr(), "https://example.com/b%20c")
    assertEq(enc.port(), None)
    assertEq(enc.effectivePort(), 443)
    assertEq(Url.parse("http://user:pw@example.com/").unwrapErr().kind(), ErrorKind.InvalidUrl)
    assertEq(Url.parse("http://exa mple.com/").unwrapErr().kind(), ErrorKind.InvalidUrl)
    assertEq(Url.parse("/relative").unwrapErr().kind(), ErrorKind.InvalidUrl)

    // `url.Url` in and out.
    let web = WebUrl.parse("https://api.test/v1/").unwrap().joinPath("search").unwrap().withQueryParam("q", "a&b")
    let req = Request.get(&web).unwrap()
    assertEq(req.url().requestTarget().asStr(), "/v1/search?q=a%26b")
    assertEq(req.url().toUrl().unwrap(), web)
    assert(Request.get(String.from("http://h/")).isOk())
}

@test
func headerMapCaseInsensitiveAndMultiValue() {
    var h = HeaderMap.new()
    h.insert("Content-Type", "text/plain")
    assertEq(h.get("content-type"), Some("text/plain"))
    assertEq(h.get("CONTENT-TYPE"), Some("text/plain"))
    h.insert("content-type", "application/json")
    assertEq(h.get("Content-Type"), Some("application/json"))
    assertEq(h.len(), 1)

    h.append("Set-Cookie", "a=1")
    h.append("set-cookie", "b=2")
    let cookies = h.getAll("SET-COOKIE")
    assertEq(cookies.len(), 2)
    assertEq(cookies[0], "a=1")
    assertEq(cookies[1], "b=2")

    // Replacing a multi-value header in place removes all duplicates.
    h.insert("SET-COOKIE", "only=1")
    let replaced = h.getAll("set-cookie")
    assertEq(replaced.len(), 1)
    assertEq(replaced[0], "only=1")

    h.remove("Set-Cookie")
    assertEq(h.containsKey("set-cookie"), false)
    assertEq(h.len(), 1)

    // Overflow past 8 inline header slots + remove across inline/overflow boundary.
    var big = HeaderMap.new()
    var n: uint = 0
    while n < 12 {
        let k = format("x-hdr-{n}")
        let v = format("value-number-{n}-with-extra-padding-past-30-bytes")
        big.insert(k.asStr(), v.asStr())
        n += 1
    }
    assertEq(big.len(), 12)
    assertEq(big.get("X-HDR-0"), Some("value-number-0-with-extra-padding-past-30-bytes"))
    assertEq(big.get("x-hdr-11"), Some("value-number-11-with-extra-padding-past-30-bytes"))
    big.remove("x-hdr-2")
    assertEq(big.len(), 11)
    assertEq(big.get("x-hdr-2"), None)
    assertEq(big.get("x-hdr-9"), Some("value-number-9-with-extra-padding-past-30-bytes"))
}

@test
func sansIoParsingSmugglingAndChunkedOneByteAtATime() {
    // Incremental head parsing returns None until `\r\n\r\n`.
    let partial = "GET /hello HTTP/1.1\r\nHost: local\r\n".asBytes()
    assert(parseRequestHead(partial).unwrap().isNone())

    let full = "GET /hello?x=1 HTTP/1.1\r\nHost: local\r\nX-Custom: val\r\n\r\n".asBytes()
    let (head, consumed) = parseRequestHead(full).unwrap().unwrap()
    assertEq(consumed, full.len())
    assertEq(head.method, Method.Get)
    assertEq(head.target.asStr(), "/hello?x=1")
    assertEq(head.version, Version.Http11)
    assertEq(head.headers.get("x-custom"), Some("val"))
    assertEq(head.bodyMode, BodyMode.Empty)

    // Smuggling / invalid HTTP rejections.
    let both = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n".asBytes()
    assertEq(parseRequestHead(both).unwrapErr().kind(), ErrorKind.InvalidHttp)

    let conflictCl = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 7\r\n\r\n".asBytes()
    assertEq(parseRequestHead(conflictCl).unwrapErr().kind(), ErrorKind.InvalidHttp)

    let noHost = "GET / HTTP/1.1\r\n\r\n".asBytes()
    assertEq(parseRequestHead(noHost).unwrapErr().kind(), ErrorKind.InvalidHttp)

    // Chunked decoder fed 1 byte at a time, with chunk extension and trailer.
    let wire = "5;ext=foo\r\nhello\r\n7\r\n, world\r\n0\r\nX-Trailer: done\r\n\r\n".asBytes()
    var dec = ChunkDecoder.new(1024)
    var inBuf = ByteBuffer.new()
    var outBuf = ByteBuffer.new()
    var finished = false
    var i: uint = 0
    while i < wire.len() {
        inBuf.push(wire[i])
        finished = dec.decode(&mut inBuf, &mut outBuf).unwrap()
        i += 1
    }
    assert(finished)
    assertEq(inBuf.len(), 0)
    assertEq(outBuf.asSlice(), "hello, world".asBytes())

    // Round-trip encodeChunked -> ChunkDecoder.
    let parts = ["first ".asBytes(), "second".asBytes()]
    var encoded = encodeChunked(&parts)
    var dec2 = ChunkDecoder.new(1024)
    var out2 = ByteBuffer.new()
    assert(dec2.decode(&mut encoded, &mut out2).unwrap())
    assertEq(out2.asSlice(), "first second".asBytes())
}

// --- 2. In-memory io.duplex tests (no sockets) ---

async func duplexRouter(req: Request) -> Response {
    if req.path() == "/hello" {
        return Response.fromText(format("hi {}", req.header("x-user").unwrapOr("guest")))
    }
    if req.path() == "/echo" {
        return Response.ok()
            .withHeader("x-method", req.method().asStr())
            .withBody(req.intoBody())
    }
    if req.path() == "/empty" {
        return Response.new(StatusCode.NO_CONTENT)
    }
    Response.notFound()
}

@test
async func duplexKeepAliveChunkedAndBadRequest() {
    // Keep-alive: 3 sequential requests over one in-memory duplex stream.
    var (client, server) = io.duplex(4096)
    let srv = task.spawn(async {
        let _ = serveConnection(server, &duplexRouter).await
    })
    var readBuf = ByteBuffer.new()

    let r1 = Request.get("http://duplex/hello").unwrap().withHeader("X-User", "ada")
    let (res1, ka1) = sendOverWithBuffer(&mut client, &mut readBuf, &r1, true, DEFAULT_MAX_BODY_BYTES).await.unwrap()
    assert(ka1)
    assertEq(res1.status(), StatusCode.OK)
    assertEq(res1.text().unwrap().asStr(), "hi ada")

    let r2 = Request.post("http://duplex/echo").unwrap().withTextBody("stream payload")
    let (res2, ka2) = sendOverWithBuffer(&mut client, &mut readBuf, &r2, true, DEFAULT_MAX_BODY_BYTES).await.unwrap()
    assert(ka2)
    assertEq(res2.header("x-method"), Some("POST"))
    assertEq(res2.text().unwrap().asStr(), "stream payload")

    let r3 = Request.head("http://duplex/hello").unwrap()
    let (res3, ka3) = sendOverWithBuffer(&mut client, &mut readBuf, &r3, false, DEFAULT_MAX_BODY_BYTES).await.unwrap()
    assert(!ka3)
    assertEq(res3.status(), StatusCode.OK)
    assertEq(res3.body().len(), 0)
    srv.await

    // Chunked request body sent raw to serveConnection.
    var (c2, s2) = io.duplex(4096)
    let srv2 = task.spawn(async {
        let _ = serveConnection(s2, &duplexRouter).await
    })
    let chunkedReq = "POST /echo HTTP/1.1\r\nHost: duplex\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\npart\r\n4\r\n-two\r\n0\r\n\r\n"
    c2.writeAll(chunkedReq.asBytes()).await.unwrap()
    var rawResp = String.new()
    c2.readText(&mut rawResp).await.unwrap()
    srv2.await
    assert(rawResp.asStr().startsWith("HTTP/1.1 200 OK\r\n"))
    assert(rawResp.asStr().endsWith("\r\n\r\npart-two"))

    // Malformed request -> 400 Bad Request.
    var (c3, s3) = io.duplex(4096)
    let srv3 = task.spawn(async {
        let _ = serveConnection(s3, &duplexRouter).await
    })
    c3.writeAll("NOT_HTTP\r\n\r\n".asBytes()).await.unwrap()
    var badResp = String.new()
    c3.readText(&mut badResp).await.unwrap()
    srv3.await
    assert(badResp.asStr().startsWith("HTTP/1.1 400 Bad Request\r\n"))

    // Pipelined HTTP/1.1 requests sent in a single write + Date header check.
    var (c4, s4) = io.duplex(16384)
    let srv4 = task.spawn(async {
        let _ = serveConnection(s4, &duplexRouter).await
    })
    let pipelined = "GET /hello HTTP/1.1\r\nHost: duplex\r\nX-User: one\r\n\r\nGET /hello HTTP/1.1\r\nHost: duplex\r\nX-User: two\r\n\r\nGET /hello HTTP/1.1\r\nHost: duplex\r\nX-User: three\r\nConnection: close\r\n\r\n"
    c4.writeAll(pipelined.asBytes()).await.unwrap()
    var pipeBuf = ByteBuffer.new()
    var gotCount: uint = 0
    let expectedBodies = ["hi one", "hi two", "hi three"]
    while gotCount < 3 {
        let head = loop {
            if let Some((h, consumed)) = parseResponseHead(pipeBuf.asSlice(), false).unwrap() {
                pipeBuf.advance(consumed)
                break h
            }
            let n = c4.readBuf(&mut pipeBuf).await.unwrap()
            assert(n > 0)
        }
        assertEq(head.status, StatusCode.OK)
        let date = head.headers.get("date").unwrap()
        assertEq(date.len(), 29)
        assert(date.endsWith(" GMT"))
        let expectedLen = match head.bodyMode {
            BodyMode.Fixed(n) => n as uint
            _ => panic("expected fixed length body")
        }
        while pipeBuf.len() < expectedLen {
            let n = c4.readBuf(&mut pipeBuf).await.unwrap()
            assert(n > 0)
        }
        let body = pipeBuf.splitTo(expectedLen)
        assertEq(body.asSlice(), expectedBodies[gotCount].asBytes())
        gotCount += 1
    }
    srv4.await

    // Large body (> 4096 bytes) exercises writeVectored path.
    var (c5, s5) = io.duplex(65536)
    let srv5 = task.spawn(async {
        let _ = serveConnection(s5, &duplexRouter).await
    })
    var big = ByteBuffer.withCapacity(8192)
    var bi: uint = 0
    while bi < 8192 {
        big.push(65 + (bi % 26) as uint8)
        bi += 1
    }
    let bigBytes = big.freeze()
    let bigReq = Request.post("http://duplex/echo").unwrap().withBody(bigBytes.clone())
    var bigReadBuf = ByteBuffer.new()
    let (bigRes, _) = sendOverWithBuffer(&mut c5, &mut bigReadBuf, &bigReq, false, DEFAULT_MAX_BODY_BYTES).await.unwrap()
    assertEq(bigRes.status(), StatusCode.OK)
    assertEq(bigRes.body().len(), 8192)
    assertEq(bigRes.body().asSlice(), bigBytes.asSlice())
    srv5.await

    // HTTP/1.0 with Connection: Keep-Alive must echo `connection: keep-alive`.
    var (c6, s6) = io.duplex(4096)
    let srv6 = task.spawn(async {
        let _ = serveConnection(s6, &duplexRouter).await
    })
    c6.writeAll("GET /hello HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n".asBytes()).await.unwrap()
    var h10Buf = ByteBuffer.new()
    let h10Head = loop {
        if let Some((h, consumed)) = parseResponseHead(h10Buf.asSlice(), false).unwrap() {
            h10Buf.advance(consumed)
            break h
        }
        let n = c6.readBuf(&mut h10Buf).await.unwrap()
        assert(n > 0)
    }
    assertEq(h10Head.status, StatusCode.OK)
    assertEq(h10Head.headers.get("connection"), Some("keep-alive"))
    c6.close().await.unwrap()
    srv6.await

    // Long path + query (> 30 bytes) + > 8 request headers exercises zero-copy Bytes spans & overflow.
    var (c7, s7) = io.duplex(8192)
    let srv7 = task.spawn(async {
        let _ = serveConnection(s7, &duplexRouter).await
    })
    let longReq = "GET /hello?param=this_is_a_very_long_query_string_past_thirty_bytes HTTP/1.1\r\nHost: duplex.example.com:8080\r\nX-1: a\r\nX-2: b\r\nX-3: c\r\nX-4: d\r\nX-5: e\r\nX-6: f\r\nX-7: g\r\nX-8: h\r\nX-User: zero-copy-header-value-exceeding-30-bytes\r\nConnection: close\r\n\r\n"
    c7.writeAll(longReq.asBytes()).await.unwrap()
    var longResp = String.new()
    c7.readText(&mut longResp).await.unwrap()
    srv7.await
    assert(longResp.asStr().startsWith("HTTP/1.1 200 OK\r\n"))
    assert(longResp.asStr().endsWith("\r\n\r\nhi zero-copy-header-value-exceeding-30-bytes"))
}

// --- 3. Live TCP loopback tests (async + blocking clients + redirects) ---

async func testServerHandler(req: Request) -> Response {
    let path = req.path()
    if path == "/hello" {
        let q = req.query().unwrapOr("")
        return Response.fromText(format("hello:{q}"))
    }
    if path == "/echo" {
        return Response.ok()
            .withHeader("x-seen-method", req.method().asStr())
            .withBody(req.intoBody())
    }
    if path == "/redir-302" {
        return Response.new(StatusCode.FOUND).withHeader("location", "/hello?from=302")
    }
    if path == "/redir-307" {
        return Response.new(StatusCode.TEMPORARY_REDIRECT).withHeader("location", "/echo")
    }
    if path == "/loop" {
        return Response.redirect("/loop")
    }
    Response.notFound()
}

@test
async func liveTcpAsyncBlockingRedirectsAndShutdown() {
    let listener = TcpListener.bind("127.0.0.1:0").await.unwrap()
    let addr = listener.localAddress().unwrap()
    let base = format("http://{addr}")

    let (stopTx, stopRx) = channel.bounded<()>(1)
    let serverTask = task.spawn(async {
        let stopFut = async { let _ = stopRx.recv().await }
        // `stopFut` isn't Unpin, box-pin it for `serveWithShutdown`.
        let pinnedStop = Box.pin(stopFut)
        serveWithShutdown(listener, testServerHandler, pinnedStop).await.unwrap()
    })

    // 1. Async GET, POST, 404.
    let res1 = http.get(format("{base}/hello?lang=vertex").asStr()).await.unwrap()
    assertEq(res1.status(), StatusCode.OK)
    assertEq(res1.text().unwrap().asStr(), "hello:lang=vertex")

    let client = Client.new().withTimeout(Duration.fromSecs(5))
    let res2 = client.post(format("{base}/echo").asStr(), Bytes.from("posted data")).await.unwrap()
    assertEq(res2.status(), StatusCode.OK)
    assertEq(res2.header("x-seen-method"), Some("POST"))
    assertEq(res2.text().unwrap().asStr(), "posted data")

    let res404 = client.get(format("{base}/missing").asStr()).await.unwrap()
    assertEq(res404.status(), StatusCode.NOT_FOUND)

    // 2. Redirects: 302 -> GET, 307 preserves POST + body, loop -> TooManyRedirects.
    let r302 = client.get(format("{base}/redir-302").asStr()).await.unwrap()
    assertEq(r302.status(), StatusCode.OK)
    assertEq(r302.text().unwrap().asStr(), "hello:from=302")

    let r307 = client.post(format("{base}/redir-307").asStr(), Bytes.from("keep me")).await.unwrap()
    assertEq(r307.status(), StatusCode.OK)
    assertEq(r307.header("x-seen-method"), Some("POST"))
    assertEq(r307.text().unwrap().asStr(), "keep me")

    let loopErr = Client.new().withMaxRedirects(3).get(format("{base}/loop").asStr()).await.unwrapErr()
    assertEq(loopErr.kind(), ErrorKind.TooManyRedirects)

    // 3. Concurrent requests against the same server.
    let u1 = format("{base}/hello?n=1")
    let u2 = format("{base}/hello?n=2")
    let (c1, c2) = task.join(http.get(u1.asStr()), http.get(u2.asStr())).await
    assertEq(c1.unwrap().text().unwrap().asStr(), "hello:n=1")
    assertEq(c2.unwrap().text().unwrap().asStr(), "hello:n=2")

    // 4. Blocking client (`http.getBlocking`) running off-runtime on a thread.
    let blockingUrl = format("{base}/hello?mode=blocking")
    let blockingText = task.spawnBlocking(func() -> string {
        let r = http.getBlocking(blockingUrl.asStr()).unwrap()
        r.text().unwrap()
    }).await
    assertEq(blockingText.asStr(), "hello:mode=blocking")

    // 5. Clean shutdown.
    stopTx.send(()).await.unwrap()
    serverTask.await
}

@test
async func threadPerCoreRunLocalAndReusePort() {
    let listener = TcpListener.bindReusePort("127.0.0.1:0").await.unwrap()
    let addr = listener.localAddress().unwrap()
    let base = format("http://{addr}")
    let (stopTx, stopRx) = channel.bounded<()>(1)

    let worker = thread.spawn(func() {
        task.runLocal(async {
            let stopFut = async { let _ = stopRx.recv().await }
            var pinnedStop = Box.pin(stopFut)
            loop {
                match task.select(listener.accept(), &mut pinnedStop).await {
                    future.Either.Left(accepted) => {
                        let (stream, _) = accepted.unwrap()
                        let _ = stream.setNoDelay(true)
                        task.spawnLocal(async {
                            let _ = serveConnection(stream, &testServerHandler).await
                        })
                    }
                    future.Either.Right(_) => return
                }
            }
        })
    })

    // Fire several concurrent requests into the thread-local reactor.
    let u1 = format("{base}/hello?core=1")
    let u2 = format("{base}/hello?core=2")
    let (r1, r2) = task.join(http.get(u1.asStr()), http.get(u2.asStr())).await
    assertEq(r1.unwrap().text().unwrap().asStr(), "hello:core=1")
    assertEq(r2.unwrap().text().unwrap().asStr(), "hello:core=2")

    stopTx.send(()).await.unwrap()
    worker.join().unwrap()
}

async func tlsHandler(req: Request) -> Response {
    let alpn = match req.tls() {
        Some(info) => match info.alpn() {
            Some(p) => p.toString()
            None => "none".toString()
        }
        None => "plain".toString()
    }
    Response.fromText(format("secure {} alpn={alpn}", req.path()))
}

@test
async func httpsServeTlsAndClient() {
    let ca = testing.Authority.new()
    let listener = TcpListener.bind("127.0.0.1:0").await.unwrap()
    let port = listener.localAddress().unwrap().port()
    let config = tls.ServerConfig.new(ca.issue(&["localhost", "127.0.0.1"]))
    task.spawn(async {
        let _ = serveTlsListener(listener, config, tlsHandler).await
    })

    let client = Client.new().withTimeout(Duration.fromSecs(5)).withTls(tls.ClientConfig.new().withRoots(ca.roots()))
    let res = client.get(format("https://localhost:{port}/hi").asStr()).await.unwrap()
    assertEq(res.status(), StatusCode.OK)
    assertEq(res.text().unwrap().asStr(), "secure /hi alpn=http/1.1")

    let byIp = client.get(format("https://127.0.0.1:{port}/ip").asStr()).await.unwrap()
    assertEq(byIp.text().unwrap().asStr(), "secure /ip alpn=http/1.1")

    // The OS's roots don't know the test CA.
    let err = Client.new().get(format("https://localhost:{port}/").asStr()).await.unwrapErr()
    assertEq(err.kind(), ErrorKind.Tls)
    assertEq(err.tlsError().unwrap().certificateError().unwrap().kind(), x509.ErrorKind.UnknownIssuer)

    // Blocking client.
    let url = format("https://localhost:{port}/blocking")
    let roots = ca.roots()
    let text = task.spawnBlocking(func() -> string {
        let c = Client.new().withTls(tls.ClientConfig.new().withRoots(roots))
        c.getBlocking(url.asStr()).unwrap().text().unwrap()
    }).await
    assertEq(text.asStr(), "secure /blocking alpn=http/1.1")
}

// --- 5. Protocol upgrades (101 Switching Protocols) ---

/// Upper-cases everything it reads until the peer closes: a stand-in
/// protocol for the upgrade tests.
async func shout(var io: Upgraded) {
    var buf: [uint8; 256] = [0; 256]
    loop {
        let n = io.read(&mut buf).await.unwrapOr(0)
        if n == 0 { break }
        var i: uint = 0
        while i < n {
            if buf[i] >= 97 && buf[i] <= 122 { buf[i] -= 32 }
            i += 1
        }
        if io.writeAll(&buf[..n]).await.isErr() { break }
        let _ = io.flush().await
    }
}

async func upgradeRouter(req: Request) -> Response {
    if req.path() == "/shout" && req.header("upgrade") == Some("shout") {
        return Response.switchingProtocols("shout").withUpgrade(shout)
    }
    if req.path() == "/not-101" {
        // A hook on anything but a 101 is dropped.
        return Response.ok().withTextBody("plain").withUpgrade(shout)
    }
    Response.new(StatusCode.UPGRADE_REQUIRED).withTextBody("upgrade required")
}

@test
async func upgradeOverDuplexKeepsReadAhead() {
    // A raw client sends the upgrade request and protocol bytes in one write:
    // the hook must see the bytes that arrived with the head.
    var (client, server) = io.duplex(4096)
    let srv = task.spawn(async {
        let _ = serveConnection(server, &upgradeRouter).await
    })
    client.writeAll("GET /shout HTTP/1.1\r\nHost: d\r\nConnection: upgrade\r\nUpgrade: shout\r\n\r\nearly".asBytes()).await.unwrap()
    var buf = ByteBuffer.new()
    let head = loop {
        if let Some((h, used)) = parseResponseHead(buf.asSlice(), false).unwrap() {
            buf.advance(used)
            break h
        }
        assert(client.readBuf(&mut buf).await.unwrap() > 0)
    }
    assertEq(head.status, StatusCode.SWITCHING_PROTOCOLS)
    assertEq(head.headers.get("upgrade"), Some("shout"))
    assertEq(head.headers.get("content-length"), None)
    while buf.len() < 5 {
        assert(client.readBuf(&mut buf).await.unwrap() > 0)
    }
    assertEq(buf.asSlice(), "EARLY".asBytes())
    client.close().await.unwrap()
    srv.await

    // upgradeOver: the client side, then a refused upgrade.
    let (c2, s2) = io.duplex(4096)
    let srv2 = task.spawn(async {
        let _ = serveConnection(s2, &upgradeRouter).await
    })
    let req = Request.get("http://d/shout").unwrap().withHeader("upgrade", "shout")
    let (res, upgraded) = upgradeOver(c2, &req, DEFAULT_MAX_BODY_BYTES).await.unwrap()
    assertEq(res.status(), StatusCode.SWITCHING_PROTOCOLS)
    var io2 = upgraded.unwrap()
    io2.writeAll("abc".asBytes()).await.unwrap()
    var out: [uint8; 3] = [0; 3]
    io2.readExact(&mut out).await.unwrap()
    assertEq(&out[..], "ABC".asBytes())
    io2.close().await.unwrap()
    srv2.await

    let (c3, s3) = io.duplex(4096)
    let srv3 = task.spawn(async {
        let _ = serveConnection(s3, &upgradeRouter).await
    })
    let refused = Request.get("http://d/not-101").unwrap().withHeader("upgrade", "shout")
    let (res3, none) = upgradeOver(c3, &refused, DEFAULT_MAX_BODY_BYTES).await.unwrap()
    assertEq(res3.status(), StatusCode.OK)
    assertEq(res3.text().unwrap().asStr(), "plain")
    assert(none.isNone())
    srv3.await

    // An upgrade request without an `upgrade` header is a caller error.
    let (c4, _s4) = io.duplex(64)
    let bad = Request.get("http://d/shout").unwrap()
    assertEq(upgradeOver(c4, &bad, DEFAULT_MAX_BODY_BYTES).await.unwrapErr().kind(), ErrorKind.InvalidHeader)
}

@test
async func clientUpgradeOverTcp() {
    let listener = TcpListener.bind("127.0.0.1:0").await.unwrap()
    let port = listener.localAddress().unwrap().port()
    task.spawn(async {
        let _ = http.serveListener(listener, upgradeRouter).await
    })
    let client = Client.new().withTimeout(Duration.fromSecs(5))
    let req = Request.get(format("http://127.0.0.1:{port}/shout").asStr()).unwrap().withHeader("upgrade", "shout")
    let (res, upgraded) = client.upgrade(req).await.unwrap()
    assertEq(res.status(), StatusCode.SWITCHING_PROTOCOLS)
    var io = upgraded.unwrap()
    assert(io.tls().isNone())
    io.writeAll("over tcp".asBytes()).await.unwrap()
    var out: [uint8; 8] = [0; 8]
    io.readExact(&mut out).await.unwrap()
    assertEq(&out[..], "OVER TCP".asBytes())

    let plain = Request.get(format("http://127.0.0.1:{port}/other").asStr()).unwrap().withHeader("upgrade", "shout")
    let (res2, none) = client.upgrade(plain).await.unwrap()
    assertEq(res2.status().asUint16(), 426)
    assert(none.isNone())
}

// --- 6. Redirect policy, HTTP ranges, and streaming responses ---

@test
func contentRangeParsingAndRequestRangeBuilder() {
    let req1 = Request.get("http://example.com/file").unwrap().withRange(0, Some(99))
    assertEq(req1.header("range"), Some("bytes=0-99"))

    let req2 = Request.get("http://example.com/file").unwrap().withRangeFrom(512)
    assertEq(req2.header("range"), Some("bytes=512-"))

    let cr1 = ContentRange.parse("bytes 100-199/1000").unwrap()
    assertEq(cr1.start, Some(100))
    assertEq(cr1.end, Some(199))
    assertEq(cr1.total, Some(1000))
    assertEq(cr1.len(), Some(100))

    let cr2 = ContentRange.parse("BYTES 0-0/*").unwrap()
    assertEq(cr2.start, Some(0))
    assertEq(cr2.end, Some(0))
    assertEq(cr2.total, None)
    assertEq(cr2.len(), Some(1))

    let cr3 = ContentRange.parse("bytes */500").unwrap()
    assertEq(cr3.start, None)
    assertEq(cr3.end, None)
    assertEq(cr3.total, Some(500))
    assertEq(cr3.len(), None)

    assert(ContentRange.parse("bytes */*").isNone())
    assert(ContentRange.parse("bytes 200-100/1000").isNone())
    assert(ContentRange.parse("bytes 0-1000/1000").isNone())
    assert(ContentRange.parse("items 0-5/10").isNone())

    let res = Response.new(StatusCode.PARTIAL_CONTENT).withHeader("content-range", "bytes 10-19/50")
    assertEq(res.contentRange(), Some(ContentRange { start: Some(10), end: Some(19), total: Some(50) }))
}

@test
async func streamingOverDuplexChunkedUntilEofAndTruncated() {
    // 1. Chunked response streamed incrementally.
    let (c1, var s1) = io.duplex(256)
    let srv1 = task.spawn(async {
        var reqBuf = ByteBuffer.new()
        loop {
            let n = s1.readBuf(&mut reqBuf).await.unwrap()
            if n == 0 || reqBuf.asSlice().len() >= 4 {
                if let Some(_) = parseRequestHead(reqBuf.asSlice()).unwrap() {
                    break
                }
            }
        }
        s1.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".asBytes()).await.unwrap()
        s1.writeAll("5\r\nhello\r\n".asBytes()).await.unwrap()
        s1.writeAll("7\r\n, world\r\n0\r\n\r\n".asBytes()).await.unwrap()
        s1.close().await.unwrap()
    })
    var sr1 = sendStreamingOver(c1, &Request.get("http://d/chunked").unwrap()).await.unwrap()
    assertEq(sr1.status(), StatusCode.OK)
    var out1: Vec<uint8> = Vec.new()
    var tiny: [uint8; 3] = [0; 3]
    loop {
        let n = sr1.read(&mut tiny).await.unwrap()
        if n == 0 { break }
        out1.extendFromSlice(&tiny[..n])
    }
    assertEq(out1.asSlice(), "hello, world".asBytes())
    srv1.await

    // 2. Until-EOF body (HTTP/1.0 without Content-Length).
    let (c2, var s2) = io.duplex(256)
    let srv2 = task.spawn(async {
        var reqBuf = ByteBuffer.new()
        loop {
            let _ = s2.readBuf(&mut reqBuf).await.unwrap()
            if let Some(_) = parseRequestHead(reqBuf.asSlice()).unwrap() {
                break
            }
        }
        s2.writeAll("HTTP/1.0 200 OK\r\n\r\nuntil eof payload".asBytes()).await.unwrap()
        s2.close().await.unwrap()
    })
    var sr2 = sendStreamingOver(c2, &Request.get("http://d/eof").unwrap()).await.unwrap()
    assertEq(sr2.text(1024).await.unwrap().asStr(), "until eof payload")
    srv2.await

    // 3. Truncated Fixed body surfaces UnexpectedEof.
    let (c3, var s3) = io.duplex(256)
    let srv3 = task.spawn(async {
        var reqBuf = ByteBuffer.new()
        loop {
            let _ = s3.readBuf(&mut reqBuf).await.unwrap()
            if let Some(_) = parseRequestHead(reqBuf.asSlice()).unwrap() {
                break
            }
        }
        s3.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort".asBytes()).await.unwrap()
        s3.close().await.unwrap()
    })
    var sr3 = sendStreamingOver(c3, &Request.get("http://d/trunc").unwrap()).await.unwrap()
    var buf3: [uint8; 64] = [0; 64]
    let n3 = sr3.read(&mut buf3).await.unwrap()
    assertEq(&buf3[..n3], "short".asBytes())
    let eofErr = sr3.read(&mut buf3).await.unwrapErr()
    assertEq(eofErr.kind(), io.ErrorKind.UnexpectedEof)
    srv3.await
}

async func rangeAndStreamHandler(req: Request) -> Response {
    if req.path() == "/redir" {
        return Response.new(StatusCode.FOUND)
            .withHeader("location", "/data")
            .withHeader("x-repo-commit", "abc123")
    }
    if req.path() == "/data" {
        let full = "0123456789abcdefghijklmnopqrstuvwxyz"
        let bytes = full.asBytes()
        if let Some(rangeVal) = req.header("range") {
            if rangeVal == "bytes=10-" {
                return Response.new(StatusCode.PARTIAL_CONTENT)
                    .withHeader("content-range", format("bytes 10-{}/{}", bytes.len() - 1, bytes.len()).asStr())
                    .withBody(Bytes.copyFromSlice(&bytes[10..]))
            }
        }
        return Response.ok().withBody(Bytes.copyFromSlice(bytes))
    }
    Response.notFound()
}

@test
async func redirectsNoneStreamingAndRangesOverTcp() {
    let listener = TcpListener.bind("127.0.0.1:0").await.unwrap()
    let addr = listener.localAddress().unwrap()
    let base = format("http://{addr}")
    let (stopTx, stopRx) = channel.bounded<()>(1)
    let serverTask = task.spawn(async {
        let stopFut = async { let _ = stopRx.recv().await }
        let pinnedStop = Box.pin(stopFut)
        serveWithShutdown(listener, rangeAndStreamHandler, pinnedStop).await.unwrap()
    })

    // 1. Redirects.None and withMaxRedirects(0) return the 302 directly.
    let noRedir = Client.new().withRedirects(Redirects.None)
    let headRes = noRedir.send(Request.head(format("{base}/redir").asStr()).unwrap()).await.unwrap()
    assertEq(headRes.status(), StatusCode.FOUND)
    assertEq(headRes.header("location"), Some("/data"))
    assertEq(headRes.header("x-repo-commit"), Some("abc123"))

    let zeroRedir = Client.new().withMaxRedirects(0)
    let headRes2 = zeroRedir.send(Request.head(format("{base}/redir").asStr()).unwrap()).await.unwrap()
    assertEq(headRes2.status(), StatusCode.FOUND)

    // 2. Async streaming with Range resume.
    let rangeReq = Request.get(format("{base}/data").asStr()).unwrap().withRangeFrom(10)
    var streamRes = Client.new().sendStreaming(rangeReq).await.unwrap()
    assertEq(streamRes.status(), StatusCode.PARTIAL_CONTENT)
    assertEq(streamRes.contentLength(), Some(26))
    let cr = streamRes.contentRange().unwrap()
    assertEq(cr.start, Some(10))
    assertEq(cr.end, Some(35))
    assertEq(cr.total, Some(36))
    var got: Vec<uint8> = Vec.new()
    var buf: [uint8; 7] = [0; 7]
    loop {
        let n = streamRes.read(&mut buf).await.unwrap()
        if n == 0 { break }
        got.extendFromSlice(&buf[..n])
    }
    assertEq(got.asSlice(), "abcdefghijklmnopqrstuvwxyz".asBytes())

    // 3. Blocking streaming + Redirects.None off-runtime.
    let baseUrl = base.clone()
    let blockingOut = task.spawnBlocking(func() -> string {
        let c0 = Client.new().withRedirects(Redirects.None)
        let r0 = c0.sendBlocking(Request.head(format("{baseUrl}/redir").asStr()).unwrap()).unwrap()
        assertEq(r0.status(), StatusCode.FOUND)
        assertEq(r0.header("location"), Some("/data"))

        let c1 = Client.new()
        var sr = c1.sendStreamingBlocking(Request.get(format("{baseUrl}/redir").asStr()).unwrap()).unwrap()
        assertEq(sr.status(), StatusCode.OK)
        assertEq(sr.contentLength(), Some(36))
        var out: Vec<uint8> = Vec.new()
        var b: [uint8; 8] = [0; 8]
        loop {
            let n = sr.readBlocking(&mut b).unwrap()
            if n == 0 { break }
            out.extendFromSlice(&b[..n])
        }
        String.fromUtf8(out).unwrap()
    }).await
    assertEq(blockingOut.asStr(), "0123456789abcdefghijklmnopqrstuvwxyz")

    stopTx.send(()).await.unwrap()
    serverTask.await
}

// --- Client fixes and the connection pool, against a raw TCP server ---

/// Index just past the first `\r\n\r\n` in `buf`.
func headEnd(buf: &[uint8]) -> Option<uint> {
    var i: uint = 0
    while i + 4 <= buf.len() {
        if buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10 {
            return Some(i + 4)
        }
        i += 1
    }
    None
}

/// Answers every request on `stream` with `response` (requests have no
/// body), until the client closes. A request for `/close` gets the reply
/// and then the connection is closed.
async func rawConnection(var stream: TcpStream, response: Vec<uint8>) {
    var pending: Vec<uint8> = Vec.new()
    var buf: [uint8; 4096] = [0; 4096]
    loop {
        match headEnd(pending.asSlice()) {
            Some(end) => {
                let closeAfter = String.fromUtf8(pending[0..end].toVec()).unwrap().contains("/close")
                if stream.writeAll(response.asSlice()).await.isErr() {
                    return
                }
                if closeAfter {
                    return
                }
                pending.drain(0..end)
            }
            None => {
                let n = match stream.read(&mut buf).await {
                    Ok(n) => n
                    Err(_) => return
                }
                if n == 0 {
                    return
                }
                pending.extendFromSlice(&buf[0..n])
            }
        }
    }
}

/// Accepts `connections` connections, counting them in `accepted`.
async func rawServer(listener: TcpListener, connections: uint, accepted: Arc<AtomicUint>, response: Vec<uint8>) {
    var i: uint = 0
    while i < connections {
        let (stream, _) = listener.accept().await.unwrap()
        accepted.fetchAdd(1, Ordering.SeqCst)
        let r = response.clone()
        task.spawn(rawConnection(stream, r))
        i += 1
    }
}

@test
async func interimResponsesAreSkipped() {
    let listener = TcpListener.bind("127.0.0.1:0").await.unwrap()
    let base = format("http://{}", listener.localAddress().unwrap())
    let accepted = Arc.new(AtomicUint.new(0))
    let wire = "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Final: yes\r\n\r\nok"
    let server = task.spawn(rawServer(listener, 2, accepted.clone(), wire.asBytes().toVec()))

    let client = Client.new()
    let res = client.get(&format("{base}/a")).await.unwrap()
    assertEq(res.status(), StatusCode.OK)
    assertEq(res.header("x-final"), Some("yes"))
    assertEq(res.header("link"), None)
    assertEq(res.body().asSlice(), "ok".asBytes())
    // Again on the same connection: nothing of the interim replies is left over.
    let again = client.get(&format("{base}/b")).await.unwrap()
    assertEq(again.body().asSlice(), "ok".asBytes())

    // The blocking client skips them too.
    let url = format("{base}/c")
    let body = task.spawnBlocking(func() -> Vec<uint8> {
        let r = Client.new().getBlocking(&url).unwrap()
        assertEq(r.status(), StatusCode.OK)
        r.body().asSlice().toVec()
    }).await
    assertEq(body.asSlice(), "ok".asBytes())
    server.await
    assertEq(accepted.load(Ordering.SeqCst), 2)
}

@test
async func hugeChunkSizesAreRefused() {
    // Sans-I/O: sizes past 64 bits, and ones that overflow when shifted.
    let sizes = ["10000000000000000", "ffffffffffffffffff", "fffffffffffffffff0"]
    for size in sizes.iter() {
        var dec = ChunkDecoder.new(1 << 40)
        var input = ByteBuffer.new()
        input.extendFromSlice(format("{size}\r\nabc\r\n0\r\n\r\n").asBytes())
        var out = ByteBuffer.new()
        assert(dec.decode(&mut input, &mut out).isErr())
    }

    // Over TCP: the client fails instead of reading a wrapped-around size.
    let listener = TcpListener.bind("127.0.0.1:0").await.unwrap()
    let base = format("http://{}", listener.localAddress().unwrap())
    let accepted = Arc.new(AtomicUint.new(0))
    let wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000001\r\nabc\r\n0\r\n\r\n"
    let server = task.spawn(rawServer(listener, 2, accepted.clone(), wire.asBytes().toVec()))
    let client = Client.new()
    assert(client.get(&format("{base}/a")).await.isErr())
    var streaming = client.sendStreaming(Request.get(format("{base}/b").asStr()).unwrap()).await.unwrap()
    var buf: [uint8; 64] = [0; 64]
    assert(streaming.read(&mut buf).await.isErr())
    server.await
}

@test
async func poolReusesAndRetiresConnections() {
    let listener = TcpListener.bind("127.0.0.1:0").await.unwrap()
    let base = format("http://{}", listener.localAddress().unwrap())
    let accepted = Arc.new(AtomicUint.new(0))
    let wire = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    // 1 pooled + 3 unpooled + 1 after closeIdle + 2 around a closed connection.
    let server = task.spawn(rawServer(listener, 7, accepted.clone(), wire.asBytes().toVec()))

    // Sequential requests share one connection.
    let pooled = Client.new()
    var i: uint = 0
    while i < 5 {
        let r = pooled.get(&format("{base}/x")).await.unwrap()
        assertEq(r.body().asSlice(), "hello".asBytes())
        i += 1
    }
    assertEq(accepted.load(Ordering.SeqCst), 1)

    // Without the pool, every request connects.
    let unpooled = Client.new().withPool(false)
    i = 0
    while i < 3 {
        let _ = unpooled.get(&format("{base}/x")).await.unwrap()
        i += 1
    }
    assertEq(accepted.load(Ordering.SeqCst), 4)

    // closeIdle drops the idle connection, so the next request connects.
    pooled.closeIdle()
    let _ = pooled.get(&format("{base}/x")).await.unwrap()
    assertEq(accepted.load(Ordering.SeqCst), 5)

    // A connection the server closed is not reused (a fresh client, so the
    // one above stays idle): the first request's connection is closed
    // after its reply, and the second request gets a new one.
    let fresh = Client.new()
    let closed = fresh.get(&format("{base}/close")).await.unwrap()
    assertEq(closed.body().asSlice(), "hello".asBytes())
    let after = fresh.get(&format("{base}/x")).await.unwrap()
    assertEq(after.body().asSlice(), "hello".asBytes())
    assertEq(accepted.load(Ordering.SeqCst), 7)
    server.await
}
