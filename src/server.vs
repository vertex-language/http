//! Async HTTP/1.1 server built over `io.Reader` + `io.Writer` and
//! `net.Listener`.

package http

import { Reader, Writer } from "io"
import { Bytes, ByteBuffer } from "bytes"
import { Listener, TcpListener, ToSocketAddresses } from "net"
import { Either } from "future"
import "task"

/// Serves HTTP/1.1 requests on a single connection (any `io.Reader + io.Writer`,
/// including `TcpStream` or an in-memory `io.DuplexStream`) until the peer
/// closes the connection or requests `Connection: close`.
public async func serveConnection<S: Reader + Writer, F: Fn(Request) -> Fut, Fut: Future<Output = Response>>(
    var stream: S,
    handler: &F,
) -> HttpResult<()> {
    var buf = ByteBuffer.new()
    loop {
        let head = loop {
            match parseRequestHead(buf.asSlice()) {
                Ok(Some((h, consumed))) => {
                    buf.advance(consumed)
                    break h
                }
                Ok(None) => {
                    let n = stream.readBuf(&mut buf).await?
                    if n == 0 {
                        if buf.isEmpty() {
                            return Ok(())
                        }
                        let bad = Response.badRequest("incomplete HTTP request")
                        let raw = encodeResponse(&bad, false, false)?
                        let _ = stream.writeAll(raw.asSlice()).await
                        let _ = stream.close().await
                        return Ok(())
                    }
                }
                Err(e) => {
                    let bad = Response.badRequest(e.message())
                    let raw = encodeResponse(&bad, false, false)?
                    let _ = stream.writeAll(raw.asSlice()).await
                    let _ = stream.close().await
                    return Ok(())
                }
            }
        }

        let body = match readBody(&mut stream, &mut buf, head.bodyMode, DEFAULT_MAX_BODY_BYTES).await {
            Ok(b) => b
            Err(e) => {
                let status = if e.kind() == ErrorKind.BodyTooLarge {
                    StatusCode.PAYLOAD_TOO_LARGE
                } else {
                    StatusCode.BAD_REQUEST
                }
                let bad = Response.new(status).withTextBody(e.message())
                let raw = encodeResponse(&bad, false, false)?
                let _ = stream.writeAll(raw.asSlice()).await
                let _ = stream.close().await
                return Ok(())
            }
        }

        let url = match Url.fromTarget(head.target.asStr(), head.headers.get("host")) {
            Ok(u) => u
            Err(e) => {
                let bad = Response.badRequest(e.message())
                let raw = encodeResponse(&bad, false, false)?
                let _ = stream.writeAll(raw.asSlice()).await
                let _ = stream.close().await
                return Ok(())
            }
        }

        let isHead = head.method == Method.Head
        let reqKeepAlive = shouldKeepAlive(head.version, &head.headers)
        let req = Request {
            method: head.method,
            url,
            version: head.version,
            headers: head.headers,
            body,
        }

        let res = handler(req).await
        let keepAlive = reqKeepAlive && shouldKeepAlive(res.version, &res.headers)
        let encoded = encodeResponse(&res, keepAlive, isHead)?
        stream.writeAll(encoded.asSlice()).await?
        stream.flush().await?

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

/// Binds a `TcpListener` on `addr` and serves HTTP/1.1 requests with `handler`.
///
/// ```vertex
/// async func hello(req: http.Request) -> http.Response {
///     http.Response.text(format("hello {}", req.path()))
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
    serveListener(listener, handler).await
}
