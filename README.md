# http

Official HTTP/1.1 client and server package for [Vertex](https://github.com/vertex-language/vertex), built around a zero-dependency sans-I/O wire codec over `std`'s `io`, `bytes`, `net`, and `task`.

- **Shared-nothing thread-per-core server by default** (`http.serve`), using isolated per-core reactors (`kqueue` on macOS, `io_uring` with automatic `epoll` fallback + `SO_REUSEPORT` on Linux) and unsynchronized per-core task queues.
- **Zero heap allocations per keep-alive request** — `Bytes`-backed zero-copy request heads, 8-slot inline `HeaderMap` with 1-byte `HeaderKind` tags, `SmallStr` inline URL/header storage, reusable connection buffers, and a 1-second cached RFC 9110 `Date` header.
- **SIMD / SWAR wire codec** — 256-byte RFC 9110 `TOKEN_TABLE`, 64-bit SWAR header validation and short-line `\n` scanning with libc `memchr` fallback, HTTP/1.1 pipelining write coalescing, and `writeVectored` (`writev`) for bodies > 4 KiB.
- **HTTPS on both ends** — `http.serveTls(addr, tls.ServerConfig, handler)` serves TLS 1.3 from the [`tls`](https://github.com/vertex-language/tls) package; the client fetches `https://` URLs with the OS's trusted roots, or your own settings with `Client.withTls`.
- **Async and blocking clients** — persistent keep-alive helpers, configurable timeouts, automatic RFC 9110 redirect handling (`301`/`302`/`303`/`307`/`308` with cross-origin `Authorization` stripping), and blocking functions that need no async runtime.
- **RFC 9112 safety checks** — rejects `Transfer-Encoding` + `Content-Length` smuggling, conflicting duplicate `Content-Length` headers, missing HTTP/1.1 `Host` headers, invalid tokens, and CR/LF/NUL header injection.

---

## Installation

Install Vertex, if you haven't yet:

```bash
curl -fsSL https://vertex-language.github.io/install.sh | sh
```

On Windows, run it in [WSL](https://learn.microsoft.com/windows/wsl/install) for now: Vertex can't link programs on Windows yet.

Then add `http` to your module:

```bash
vertex add http --git https://github.com/vertex-language/http
```

Or pin a specific tag:

```bash
vertex add http --git https://github.com/vertex-language/http --tag v0.1.0
```

Either writes this line to your `vs.mod`:

```
require http git https://github.com/vertex-language/http
```

---

## Run the examples

The programs in [`examples/`](examples) build against this checkout. From the repo root:

```bash
vertex run ./examples/roundtrip    # a server and its client in one program
vertex run ./examples/codec        # the sans-I/O codec, no sockets
vertex run ./examples/server       # serves on 127.0.0.1:8080 until Ctrl-C
vertex run ./examples/client -- http://127.0.0.1:8080/health
vertex run ./examples/client -- https://www.google.com/
vertex run ./examples/https        # an HTTPS server and client in one program
```

| Example | Shows |
| --- | --- |
| `server` | routes, methods, query strings, headers, echo and redirects |
| `client` | the blocking client: status, headers and body of any URL |
| `roundtrip` | a server on a free port, async, concurrent and blocking requests to it, then shutdown |
| `codec` | parsing a request head and chunked encoding and decoding from bytes |
| `https` | `serveTlsListener` with a test certificate, `Client.withTls`, `req.tls()`, and a public `https://` fetch |

`vertex build` builds the library and every example into `target/debug/`.

---

## Examples

### Minimal Async Server

```vertex
package main

import "http"
import { Request, Response } from "http"

async func hello(req: Request) -> Response {
    Response.fromText(format("hello {}", req.path()))
}

async func main() -> Result<(), http.Error> {
    http.serve(":8080", hello).await
}
```

### Routing, Methods, Query Parameters, and Headers

```vertex
package main

import "http"
import { Method, Request, Response, StatusCode } from "http"
import { Bytes } from "bytes"

async func router(req: Request) -> Response {
    let path = req.path()

    if path == "/health" && *req.method() == Method.Get {
        return Response.ok()
            .withHeader("content-type", "application/json")
            .withBody(Bytes.fromStatic("{\"status\":\"ok\"}".asBytes()))
    }

    if path == "/greet" {
        let name = req.query().unwrapOr("world")
        let agent = req.header("user-agent").unwrapOr("unknown")
        return Response.fromText(format("hi {name} (via {agent})"))
            .withHeader("x-powered-by", "vertex")
    }

    if path == "/echo" && *req.method() == Method.Post {
        return Response.ok()
            .withHeader("content-type", req.header("content-type").unwrapOr("application/octet-stream"))
            .withBody(req.intoBody())
    }

    if path == "/old" {
        return Response.redirect("/greet")
    }

    Response.new(StatusCode.NOT_FOUND).withTextBody("Not Found")
}

async func main() -> Result<(), http.Error> {
    http.serve("127.0.0.1:8080", router).await
}
```

### Graceful Shutdown

Use `http.serveWithShutdown` with any `net.Listener` (`TcpListener`, TLS, or Unix sockets) and a shutdown future:

```vertex
package main

import "http"
import { Request, Response } from "http"
import { TcpListener } from "net"
import "channel"
import "task"

async func handler(_req: Request) -> Response {
    Response.fromText("running".toString())
}

async func main() -> Result<(), http.Error> {
    let listener = TcpListener.bind("127.0.0.1:8080").await?
    let (stopTx, stopRx) = channel.bounded<()>(1)

    let server = task.spawn(async {
        let stopFut = async { let _ = stopRx.recv().await }
        let pinned = Box.pin(stopFut)
        http.serveWithShutdown(listener, handler, pinned).await
    })

    // Trigger shutdown when ready:
    stopTx.send(()).await.unwrap()
    server.await?
    Ok(())
}
```

If your handlers have unpredictable CPU spikes and you prefer work-stealing over thread-per-core pinning, call `http.serveWorkStealing(":8080", handler).await`.

### Async Client

```vertex
package main

import "http"
import { Client, Request } from "http"
import { Bytes } from "bytes"
import { Duration } from "time"

async func main() -> Result<(), http.Error> {
    // Quick GET helper
    let res = http.get("http://127.0.0.1:8080/health").await?
    println("{} -> {}", res.status(), res.text()?)

    // Configurable client (timeout, redirects, max body size)
    let client = Client.new()
        .withTimeout(Duration.fromSecs(5))
        .withMaxRedirects(5)
        .withMaxBodyBytes(4 * 1024 * 1024)

    let posted = client
        .post("http://127.0.0.1:8080/echo", Bytes.from("hello from vertex"))
        .await?
    println("echoed: {}", posted.text()?)

    // Custom request with headers
    let req = Request.put("http://127.0.0.1:8080/items/1")?
        .withHeader("authorization", "Bearer token")
        .withTextBody("updated payload")
    let updated = client.send(req).await?
    println("PUT status: {}", updated.status())

    Ok(())
}
```

### Blocking Client (No Async Runtime)

```vertex
package main

import "http"
import { Client, Request } from "http"
import { Duration } from "time"

func main() -> Result<(), http.Error> {
    let res = http.getBlocking("http://127.0.0.1:8080/health")?
    println("{} -> {}", res.status(), res.text()?)

    let client = Client.new().withTimeout(Duration.fromSecs(3))
    let req = Request.get("http://127.0.0.1:8080/greet")?
        .withHeader("accept", "text/plain")
    let res2 = client.sendBlocking(req)?
    println("{}", res2.text()?)
    Ok(())
}
```

### HTTPS

Serving takes a `tls.ServerConfig`; everything else about the server stays
the same. The client needs nothing for public sites, and `withTls` for your
own roots or a client certificate.

```vertex
import "http"
import tls from "tls"

async func hello(req: http.Request) -> http.Response {
    let version = match req.tls() {
        Some(info) => format("{:?}", info.version())
        None => "plain".toString()
    }
    http.Response.fromText(format("hello over {version}"))
}

async func main() -> Result<(), http.Error> {
    let identity = tls.Identity.fromPemFiles("fullchain.pem", "privkey.pem")?
    http.serveTls("0.0.0.0:443", tls.ServerConfig.new(identity), hello).await
}
```

```vertex
let page = http.get("https://example.com/").await?

let client = http.Client.new().withTls(tls.ClientConfig.new().withRoots(myRoots))
match client.get("https://internal.test/").await {
    Ok(res) => println("{}", res.status())
    Err(e) if e.kind() == http.ErrorKind.Tls => println("TLS failed: {e}")
    Err(e) => println("{e}")
}
```

`http` sets ALPN to `http/1.1` on both sides. Each server connection's
handshake runs in its own task, bounded by the config's handshake timeout
(10 seconds by default).

### In-Memory Testing with `io.duplex` (Zero Sockets)

Because `serveConnection` and `sendOverWithBuffer` are generic over `io.Reader + io.Writer`, you can unit-test handlers over an in-memory `io.duplex` stream without opening a TCP port:

```vertex
import { Request, Response, StatusCode, DEFAULT_MAX_BODY_BYTES, serveConnection, sendOverWithBuffer } from "http"
import { ByteBuffer } from "bytes"
import "io"
import "task"

async func app(req: Request) -> Response {
    Response.fromText(format("path={}", req.path()))
}

@test
async func testHandlerInMemory() {
    var (client, server) = io.duplex(4096)
    let srv = task.spawn(async {
        let _ = serveConnection(server, &app).await
    })

    var readBuf = ByteBuffer.new()
    let req = Request.get("http://test/items").unwrap()
    let (res, keepAlive) = sendOverWithBuffer(&mut client, &mut readBuf, &req, false, DEFAULT_MAX_BODY_BYTES)
        .await
        .unwrap()

    assert(!keepAlive)
    assertEq(res.status(), StatusCode.OK)
    assertEq(res.text().unwrap().asStr(), "path=/items")
    srv.await
}
```

### Sans-I/O Wire Codec & Chunked Decoding

```vertex
import { parseRequestHead, encodeChunked, ChunkDecoder } from "http"
import { ByteBuffer } from "bytes"

// Parse an HTTP/1.1 request head incrementally from any byte slice
let raw = "GET /items?limit=10 HTTP/1.1\r\nHost: example.com\r\n\r\n".asBytes()
if let Some((head, consumed)) = parseRequestHead(raw)? {
    println("{} {} ({consumed} bytes)", head.method, head.target)
}

// Encode and incrementally decode `Transfer-Encoding: chunked`
let parts = ["hello ".asBytes(), "chunked".asBytes()]
var wire = encodeChunked(&parts)
var decoder = ChunkDecoder.new(1024 * 1024)
var decoded = ByteBuffer.new()
let done = decoder.decode(&mut wire, &mut decoded)?
assert(done)
```

### Protocol Upgrades (WebSocket and Others)

A handler can answer `101 Switching Protocols` and take over the connection: the server sends the response, then runs the hook with the raw stream, in the connection's own task. Bytes the client sent after the request are kept. This is what [`websocket`](https://github.com/vertex-language/websocket) is built on; use that for WebSockets.

```vertex
import { Request, Response, Upgraded } from "http"

async func app(req: Request) -> Response {
    if req.header("upgrade") != Some("echo") {
        return Response.new(StatusCode.UPGRADE_REQUIRED).withHeader("upgrade", "echo")
    }
    Response.switchingProtocols("echo").withUpgrade(async func(var io: Upgraded) {
        var buf: [uint8; 4096] = [0; 4096]
        loop {
            let n = io.read(&mut buf).await.unwrapOr(0)
            if n == 0 || io.writeAll(&buf[..n]).await.isErr() { break }
        }
    })
}
```

On the client, `Client.upgrade(req)` (or `http.upgradeOver(stream, &req, maxBodyBytes)` over your own stream) returns the response and, on a `101`, the `Upgraded` stream. `Upgraded.tls()` gives the TLS details for HTTPS.

### URLs

`Request.get` and the other constructors take a `&string`, a `string` or a [`url.Url`](https://github.com/vertex-language/url). Absolute URLs and redirects are parsed and resolved by the `url` package, as browsers do: percent-encoding, `..` segments, IDNA and IPv6 hosts. A URL with a username or password is refused, as `fetch` refuses it. `Url.fromUrl(&u)` and `.toUrl()` convert between the two types.

```vertex
import { Url } from "url"

let search = Url.parse("https://api.example.com/v1/")?.joinPath("search")?.withQueryParam("q", "café")
let res = client.send(Request.get(&search)?).await?
```

---

## Benchmarks

Measured on Apple Silicon macOS (4 P-cores + 4 E-cores, loopback) comparing `vertex build --release` (Obsidian `-O`, default `http.serve`) against `cargo build --release` (`axum 0.8.9` + `hyper 1.13.1` + `tokio 1.54.1`). Both servers return the same static `"hello, world"` `200 OK` response with identical headers (`content-type`, `content-length`, `date`), with **0 failed requests** across every run:

| Benchmark | Vertex `http` | Rust `axum` + `hyper` + `tokio` | Vertex / Rust |
| --- | ---: | ---: | ---: |
| **Release binary size** | **419 KB** | 1.6 MB | **3.8× smaller** |
| **`ab` keep-alive (`-k -n 100000 -c 64`)** | **186,599 req/s** *(peak 193.6k)* | 183,712 req/s | **101.6%** |
| **`ab` fresh conn/req (`-n 5000 -c 32`)** | **45,542 req/s** | 42,430 req/s | **107.3%** |
| **`wrk` multi-thread (`-t4 -c64 -d5s`)** | **176,108 req/s** *(p50 **206 µs**)* | 171,612 req/s *(p50 249 µs)* | **102.6%** *(21% lower p50)* |
| **`wrk` multi-thread (`-t8 -c256 -d5s`)** | **178,072 req/s** *(p50 **463 µs**)* | 173,754 req/s *(p50 620 µs)* | **102.5%** *(34% lower p50)* |
| **`wrk` pipelined ×16 (`-t4 -c64 -d5s`)** | **1,604,422 req/s** | 986,142 req/s | **162.7% (1.63× faster)** |
| **`wrk` pipelined ×64 (`-t4 -c64 -d3s`)** | **2,322,578–2,483,716 req/s** | 1,191,758 req/s | **~2.0× faster** |

### Why It's Fast

- **Thread-per-core `task.runLocal` workers:** Each core owns an isolated reactor (`kqueue` on macOS, `io_uring` with automatic `epoll` fallback on Linux) and an unsynchronized local task queue. On Linux each worker binds its own `SO_REUSEPORT` listener; on macOS one acceptor distributes sockets round-robin before lazy reactor registration so every connection stays pinned to one core for its entire lifetime.
- **Zero-alloc keep-alive hot path:** `serveConnection` splits header bytes via `readBuf.splitTo(headerEnd).freeze()`, parses method, target, `Url`, and headers in a single pass into zero-copy byte spans + 8-slot inline `HeaderMap` + 32-byte `SmallStr`, encodes directly into a reused `writeBuf`, and reclaims `readBuf` back to offset 0 when drained.
- **SWAR + lookup tables:** O(1) 256-byte `TOKEN_TABLE` for header names, 64-bit SWAR 8-byte-at-a-time header value/UTF-8 checks and short-line `\n` scanning, falling back to SIMD libc `memchr` beyond 64 bytes.
- **Syscall batching:** Coalesces pipelined responses into a single `write`, uses `writeVectored` (`writev`) for bodies > 4 KiB, sets `TCP_NODELAY` on accepted sockets, and formats the RFC 9110 `Date` header at most once per second per connection.

---

## API Reference

### Server Functions

| Function | Description |
| --- | --- |
| `http.serve(addr, handler)` | Default shared-nothing thread-per-core HTTP/1.1 server (`SO_REUSEPORT` per core on Linux; round-robin acceptor to per-core `task.runLocal` workers on macOS/BSD). |
| `http.serveWorkStealing(addr, handler)` | Runs on `std/task`'s shared work-stealing executor (opt-out for handlers with uneven CPU spikes). |
| `http.serveListener(listener, handler)` | Accepts and serves on any `net.Listener` (`TcpListener`, TLS, Unix sockets). |
| `http.serveWithShutdown(listener, handler, shutdown)` | Like `serveListener`, returning `Ok(())` cleanly as soon as `shutdown` completes. |
| `http.serveTls(addr, config, handler)` | Serves HTTPS with a `tls.ServerConfig`: one task per connection, each running its TLS handshake and then HTTP/1.1. |
| `http.serveTlsListener(listener, config, handler)` | `serveTls` on a listener you made. |
| `http.serveConnection(stream, &handler)` | Serves HTTP/1.1 keep-alive and pipelined requests on any `io.Reader + io.Writer` (including `io.DuplexStream`). |

### Client Functions & `Client`

| Item | Methods / Signature |
| --- | --- |
| `http.get(url)` | Async `GET` helper using default `Client`. |
| `http.getBlocking(url)` | Blocking `GET` helper (no async runtime needed). |
| `http.Client` | `Client.new()`, `.withMaxRedirects(n)`, `.withTimeout(dur)`, `.withMaxBodyBytes(n)`, `.withTls(tls.ClientConfig)`, `.send(req).await`, `.get(url).await`, `.post(url, body).await`, `.sendBlocking(req)`, `.getBlocking(url)`, `.upgrade(req).await`. |
| `http.sendOver(stream, &req, maxBodyBytes)` | Sends one request (`Connection: close`) over any async `Reader + Writer`. |
| `http.sendOverWithBuffer(stream, &mut readBuf, &req, keepAlive, maxBodyBytes)` | Sends one request over a reusable keep-alive connection, returning `(Response, keepAlive)`. |
| `http.upgradeOver(stream, &req, maxBodyBytes)` | Sends an upgrade request over any async `Reader + Writer`, returning `(Response, Option<Upgraded>)`. `Client.upgrade(req)` does the same over a new connection. |

### `Request` and `Response`

| Type | Builders & Accessors |
| --- | --- |
| `Request` | Constructors: `Request.new(method, url)`, `Request.get(url)`, `Request.head(url)`, `Request.post(url)`, `Request.put(url)`, `Request.delete(url)`.<br>Modifiers: `.withHeader(name, value)`, `.withAppendedHeader(name, value)`, `.withBody(bytes)`, `.withTextBody(text)`.<br>Accessors: `.method()`, `.url()`, `.version()`, `.path()`, `.query()`, `.headers()`, `.headersMut()`, `.header(name)`, `.body()`, `.intoBody()`, `.text()`, `.tls()` (on a server, the TLS `ConnectionInfo`, or `None` for plain HTTP). |
| `Response` | Constructors: `Response.new(status)`, `Response.ok()`, `Response.fromText(body)`, `Response.fromBytes(body)`, `Response.notFound()`, `Response.badRequest(msg)`, `Response.redirect(location)`, `Response.switchingProtocols(protocol)`.<br>Modifiers: `.withUpgrade(hook)` (runs `hook(Upgraded)` after a `101`), `.withStatus(status)`, `.withHeader(name, value)`, `.withAppendedHeader(name, value)`, `.withBody(bytes)`, `.withTextBody(text)`.<br>Accessors: `.status()`, `.version()`, `.headers()`, `.headersMut()`, `.header(name)`, `.body()`, `.intoBody()`, `.text()`. |

### Core Types

| Type | Key Variants / Methods |
| --- | --- |
| `Method` | `Get`, `Head`, `Post`, `Put`, `Delete`, `Patch`, `Options`, `Connect`, `Trace`, `Custom(string)`; `Method.parse(s)`, `.asStr()`. |
| `Version` | `Http10`, `Http11`; `Version.parse(s)`, `.asStr()`. |
| `StatusCode` | Constants: `CONTINUE` (100), `SWITCHING_PROTOCOLS` (101), `OK` (200), `CREATED` (201), `ACCEPTED` (202), `NO_CONTENT` (204), `PARTIAL_CONTENT` (206), `MOVED_PERMANENTLY` (301), `FOUND` (302), `SEE_OTHER` (303), `NOT_MODIFIED` (304), `TEMPORARY_REDIRECT` (307), `PERMANENT_REDIRECT` (308), `BAD_REQUEST` (400), `UNAUTHORIZED` (401), `FORBIDDEN` (403), `NOT_FOUND` (404), `METHOD_NOT_ALLOWED` (405), `REQUEST_TIMEOUT` (408), `CONFLICT` (409), `GONE` (410), `LENGTH_REQUIRED` (411), `PAYLOAD_TOO_LARGE` (413), `UPGRADE_REQUIRED` (426), `TOO_MANY_REQUESTS` (429), `INTERNAL_SERVER_ERROR` (500), `NOT_IMPLEMENTED` (501), `BAD_GATEWAY` (502), `SERVICE_UNAVAILABLE` (503), `GATEWAY_TIMEOUT` (504).<br>Methods: `StatusCode.fromUint16(code)`, `.asUint16()`, `.canonicalReason()`, `.isInformational()`, `.isSuccess()`, `.isRedirection()`, `.isClientError()`, `.isServerError()`. |
| `HeaderMap` | `HeaderMap.new()`, `.len()`, `.isEmpty()`, `.insert(name, value)`, `.append(name, value)`, `.get(name)`, `.getAll(name)`, `.containsKey(name)`, `.remove(name)`, `.entries() -> Vec<HeaderField>`. Case-insensitive lookups with 8 inline slots. |
| `Url` | The request URL. `Url.parse(raw)`, `Url.fromUrl(&url.Url)`, `Url.fromTarget(target, hostHeader)`, `.toUrl()`, `.scheme()`, `.host()`, `.port()`, `.effectivePort()`, `.path()`, `.query()`, `.socketAddress()`, `.hostHeader()`, `.requestTarget()`, `.resolve(location)`. |
| `Upgraded` | The connection after a `101`: `Reader + Writer`, `.tls()`, `.readAhead()`, `Upgraded.new(stream, readAhead)`. |

### Sans-I/O Codec & Limits

| Symbol | Description |
| --- | --- |
| `MAX_HEADER_BYTES` | `64 * 1024` (64 KiB maximum header block size). |
| `DEFAULT_MAX_BODY_BYTES` | `16 * 1024 * 1024` (16 MiB default body limit). |
| `BodyMode` | `Empty`, `Fixed(uint64)`, `Chunked`, `UntilEof`. |
| `RequestHead` / `ResponseHead` | Structured head parsed by `parseRequestHead` / `parseResponseHead`. |
| `parseRequestHead(buf)` | Returns `HttpResult<Option<(RequestHead, uint)>>` (`None` until `\r\n\r\n`). |
| `parseResponseHead(buf, requestWasHead)` | Returns `HttpResult<Option<(ResponseHead, uint)>>`. |
| `encodeRequest(req, keepAlive)` | Serializes a `Request` to a `ByteBuffer`. |
| `encodeResponse(res, keepAlive, suppressBody)` | Serializes a `Response` to a `ByteBuffer`. |
| `shouldKeepAlive(version, &headers)` | Evaluates RFC 9112 §9.3 connection persistence. |
| `encodeChunked(chunks)` | Encodes byte slices into `Transfer-Encoding: chunked` framing. |
| `ChunkDecoder` | Incremental decoder: `ChunkDecoder.new(maxBytes)`, `.decode(&mut input, &mut output) -> HttpResult<bool>`. |

### Errors

- `HttpResult<T>` = `Result<T, Error>`
- `Error`: `.new(kind, msg)`, `.fromString(kind, msg)`, `.fromIo(ioErr)`, `.fromTls(tlsErr)`, `.kind()`, `.message()`, `.ioError()`, `.tlsError()` (implements `Display`, `Debug`, `core.error.Error`, `From<io.Error>` and `From<tls.Error>`).
- `ErrorKind`: `Io`, `InvalidUrl`, `UnsupportedScheme`, `InvalidMethod`, `InvalidStatus`, `InvalidHeader`, `InvalidHttp`, `InvalidUtf8`, `TooManyRedirects`, `ConnectionClosed`, `BodyTooLarge`, `TimedOut`, `Tls`.

---

## Testing

```bash
vertex test
```

Build a release binary with Obsidian `-O`:

```bash
vertex build --release
```
