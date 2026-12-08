//! Async HTTP/1.1 server built over `io.Reader` + `io.Writer` and
//! `net.Listener`.

package http

import { Reader, Writer, Slice as IoSlice } from "io"
import { Bytes, ByteBuffer } from "bytes"
import { Listener, TcpListener, ToSocketAddresses } from "net"
import { Either } from "future"
import "task"

/// Bodies larger than this threshold are written via `writeVectored` (`writev`)
/// when the write buffer has no queued pipelined responses, avoiding a body copy.
const VECTORED_BODY_THRESHOLD: uint = 4096

/// Maximum buffered pipelined response bytes before flushing.
const PIPELINE_FLUSH_THRESHOLD: uint = 16384

/// Writes two slices back-to-back using `writeVectored` (`writev`), handling
/// short writes across the slice boundary.
async func writeAllTwo<S: Writer>(stream: &mut S, a: &[uint8], b: &[uint8]) -> HttpResult<()> {
    var aOff: uint = 0
    var bOff: uint = 0
    let aLen = a.len()
    let bLen = b.len()
    while aOff < aLen {
        let slices = [IoSlice.new(&a[aOff..aLen]), IoSlice.new(&b[bOff..bLen])]
        let n = stream.writeVectored(&slices).await?
        if n == 0 {
            return Err(Error.new(ErrorKind.ConnectionClosed, "write zero bytes"))
        }
        let aRem = aLen - aOff
        if n <= aRem {
            aOff += n
        } else {
            aOff = aLen
            bOff += n - aRem
        }
    }
    if bOff < bLen {
        stream.writeAll(&b[bOff..bLen]).await?
    }
    Ok(())
}

/// Flushes `writeBuf` to `stream` and clears it.
async func flushWriteBuf<S: Writer>(stream: &mut S, writeBuf: &mut ByteBuffer) -> HttpResult<()> {
    if !writeBuf.isEmpty() {
        stream.writeAll(writeBuf.asSlice()).await?
        stream.flush().await?
        writeBuf.clear()
    }
    Ok(())
}

/// Serves HTTP/1.1 requests on a single connection (any `io.Reader + io.Writer`,
/// including `TcpStream` or an in-memory `io.DuplexStream`) until the peer
/// closes the connection or requests `Connection: close`.
///
/// Reuses connection read/write buffers, coalesces pipelined responses into a
/// single write, uses `writeVectored` for larger bodies, and emits a cached
/// RFC 9110 `Date` header.
public async func serveConnection<S: Reader + Writer, F: Fn(Request) -> Fut, Fut: Future<Output = Response>>(
    var stream: S,
    handler: &F,
) -> HttpResult<()> {
    var buf = ByteBuffer.withCapacity(8192)
    var writeBuf = ByteBuffer.withCapacity(4096)
    var dateCache = DateCache.new()

    loop {
        let parsed = loop {
            match findHeaderEnd(buf.asSlice()) {
                Some(headerEnd) => {
                    if headerEnd > MAX_HEADER_BYTES {
                        let bad = Response.new(StatusCode.PAYLOAD_TOO_LARGE).withTextBody("HTTP request headers exceed maximum size")
                        let _ = encodeResponseInto(&mut writeBuf, &bad, false, false, false, Some(dateCache.headerLine()), true)?
                        let _ = flushWriteBuf(&mut stream, &mut writeBuf).await
                        let _ = stream.close().await
                        return Ok(())
                    }
                    let rawHead = buf.splitTo(headerEnd).freeze()
                    match parseRequestHeadBytes(rawHead) {
                        Ok(p) => break p
                        Err(e) => {
                            let bad = Response.badRequest(e.message())
                            let _ = encodeResponseInto(&mut writeBuf, &bad, false, false, false, Some(dateCache.headerLine()), true)?
                            let _ = flushWriteBuf(&mut stream, &mut writeBuf).await
                            let _ = stream.close().await
                            return Ok(())
                        }
                    }
                }
                None => {
                    if buf.len() > MAX_HEADER_BYTES {
                        let bad = Response.new(StatusCode.PAYLOAD_TOO_LARGE).withTextBody("HTTP request headers exceed maximum size")
                        let _ = encodeResponseInto(&mut writeBuf, &bad, false, false, false, Some(dateCache.headerLine()), true)?
                        let _ = flushWriteBuf(&mut stream, &mut writeBuf).await
                        let _ = stream.close().await
                        return Ok(())
                    }
                    // Never block on read while pipelined responses are queued.
                    flushWriteBuf(&mut stream, &mut writeBuf).await?
                    let n = stream.readBuf(&mut buf).await?
                    if n == 0 {
                        if buf.isEmpty() {
                            return Ok(())
                        }
                        let bad = Response.badRequest("incomplete HTTP request")
                        let _ = encodeResponseInto(&mut writeBuf, &bad, false, false, false, Some(dateCache.headerLine()), true)?
                        let _ = flushWriteBuf(&mut stream, &mut writeBuf).await
                        let _ = stream.close().await
                        return Ok(())
                    }
                }
            }
        }

        let body = match readBody(&mut stream, &mut buf, parsed.bodyMode, DEFAULT_MAX_BODY_BYTES).await {
            Ok(b) => b
            Err(e) => {
                let status = if e.kind() == ErrorKind.BodyTooLarge {
                    StatusCode.PAYLOAD_TOO_LARGE
                } else {
                    StatusCode.BAD_REQUEST
                }
                let bad = Response.new(status).withTextBody(e.message())
                let _ = encodeResponseInto(&mut writeBuf, &bad, false, false, false, Some(dateCache.headerLine()), true)?
                let _ = flushWriteBuf(&mut stream, &mut writeBuf).await
                let _ = stream.close().await
                return Ok(())
            }
        }

        let isHead = parsed.method == Method.Head
        let reqVersion = parsed.version
        let reqKeepAlive = parsed.keepAlive
        let req = Request {
            method: parsed.method,
            url: parsed.url,
            version: reqVersion,
            headers: parsed.headers,
            body,
        }

        let res = handler(req).await
        // `req` (and its `rawHead` ref) has been dropped; reclaim `buf` back to
        // offset 0 immediately when drained so keep-alive never reallocates.
        if buf.isEmpty() {
            buf.clear()
        }
        let keepAlive = reqKeepAlive && shouldKeepAlive(res.version, &res.headers)
        let explicitKeepAlive = keepAlive && reqVersion == Version.Http10
        let dateLine = dateCache.headerLine()

        // Use zero-copy writev when no earlier pipelined responses are buffered
        // and the body exceeds VECTORED_BODY_THRESHOLD.
        let useVectored = writeBuf.isEmpty() && res.body.len() > VECTORED_BODY_THRESHOLD
        let bodyPending = encodeResponseInto(&mut writeBuf, &res, keepAlive, explicitKeepAlive, isHead, Some(dateLine), !useVectored)?

        if bodyPending {
            writeAllTwo(&mut stream, writeBuf.asSlice(), res.body.asSlice()).await?
            stream.flush().await?
            writeBuf.clear()
        } else if !keepAlive || buf.isEmpty() || writeBuf.len() >= PIPELINE_FLUSH_THRESHOLD {
            flushWriteBuf(&mut stream, &mut writeBuf).await?
        }

        if !keepAlive {
            let _ = stream.close().await
            return Ok(())
        }
    }
}

/// Accepts connections from any `net.Listener` (`TcpListener`, TLS, Unix) and
/// spawns a task per connection, running forever until an accept error occurs.
public async func serveListener<
    L: Listener,
    F: Fn(Request) -> Fut + Send + Sync + static,
    Fut: Future<Output = Response> + Send,
>(
    listener: L,
    handler: F,
) -> HttpResult<()> {
    let shared = Arc.new(handler)
    loop {
        let (stream, _) = listener.accept().await?
        let h = shared.clone()
        task.spawn(async {
            let _ = serveConnection(stream, &*h).await
        })
    }
}

/// Like `serveListener`, but stops accepting new connections cleanly as soon
/// as `shutdown` completes.
public async func serveWithShutdown<
    L: Listener,
    F: Fn(Request) -> Fut + Send + Sync + static,
    Fut: Future<Output = Response> + Send,
    S: Future + Unpin,
>(
    listener: L,
    handler: F,
    var shutdown: S,
) -> HttpResult<()> {
    let shared = Arc.new(handler)
    loop {
        match task.select(listener.accept(), &mut shutdown).await {
            Either.Left(accepted) => {
                let (stream, _) = accepted?
                let h = shared.clone()
                task.spawn(async {
                    let _ = serveConnection(stream, &*h).await
                })
            }
            Either.Right(_) => return Ok(())
        }
    }
}

/// Binds a `TcpListener` on `addr` and serves HTTP/1.1 requests with `handler`,
/// setting `TCP_NODELAY` on each accepted TCP socket.
///
/// ```vertex
/// async func hello(req: http.Request) -> http.Response {
///     http.Response.fromText(format("hello {}", req.path()))
/// }
/// http.serve(":8080", hello).await?
/// ```
public async func serve<
    A: ToSocketAddresses,
    F: Fn(Request) -> Fut + Send + Sync + static,
    Fut: Future<Output = Response> + Send,
>(
    addr: A,
    handler: F,
) -> HttpResult<()> {
    let listener = TcpListener.bind(addr).await?
    let shared = Arc.new(handler)
    loop {
        let (stream, _) = listener.accept().await?
        let _ = stream.setNoDelay(true)
        let h = shared.clone()
        task.spawn(async {
            let _ = serveConnection(stream, &*h).await
        })
    }
}
