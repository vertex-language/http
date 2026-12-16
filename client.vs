// Async and blocking HTTP/1.1 clients built on the sans-I/O codec in `h1.vs`.

package http

import { Reader, Writer, BlockingReader, BlockingWriter } from "io"
import { Bytes, ByteBuffer } from "bytes"
import { TcpStream } from "net"
import { Duration } from "time"
import "task"
import tls from "tls"
import { Arc } from "sync"
import { Debug, Formatter, Result as FmtResult } from "fmt"

/// Reads an HTTP body asynchronously according to `mode`, leaving any
/// trailing bytes (e.g. a pipelined or next keep-alive message) in `buf`.
internal async func readBody<R: Reader>(
    reader: &mut R,
    buf: &mut ByteBuffer,
    mode: BodyMode,
    maxBytes: uint64,
) -> HttpResult<Bytes> {
    match mode {
        BodyMode.Empty => Ok(Bytes.new())
        BodyMode.Fixed(expected) => {
            if expected > maxBytes {
                return Err(Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size"))
            }
            let need = expected as uint
            while buf.len() < need {
                let n = reader.readBuf(buf).await?
                if n == 0 {
                    return Err(Error.new(ErrorKind.ConnectionClosed, "unexpected EOF while reading body"))
                }
            }
            Ok(buf.splitTo(need).freeze())
        }
        BodyMode.Chunked => {
            var decoder = ChunkDecoder.new(maxBytes)
            var out = ByteBuffer.new()
            loop {
                if decoder.decode(buf, &mut out)? {
                    return Ok(out.freeze())
                }
                let n = reader.readBuf(buf).await?
                if n == 0 {
                    return Err(Error.new(ErrorKind.ConnectionClosed, "unexpected EOF in chunked body"))
                }
            }
        }
        BodyMode.UntilEof => {
            while (buf.len() as uint64) <= maxBytes {
                let n = reader.readBuf(buf).await?
                if n == 0 {
                    return Ok(buf.split().freeze())
                }
            }
            Err(Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size"))
        }
    }
}

/// Blocking counterpart to `readBody`, driving the exact same sans-I/O codec.
internal func readBodyBlocking<R: BlockingReader>(
    reader: &mut R,
    buf: &mut ByteBuffer,
    mode: BodyMode,
    maxBytes: uint64,
) -> HttpResult<Bytes> {
    var chunk: [uint8; 8192] = [0; 8192]
    match mode {
        BodyMode.Empty => Ok(Bytes.new())
        BodyMode.Fixed(expected) => {
            if expected > maxBytes {
                return Err(Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size"))
            }
            let need = expected as uint
            while buf.len() < need {
                let n = reader.readBlocking(&mut chunk)?
                if n == 0 {
                    return Err(Error.new(ErrorKind.ConnectionClosed, "unexpected EOF while reading body"))
                }
                buf.extendFromSlice(&chunk[0..n])
            }
            Ok(buf.splitTo(need).freeze())
        }
        BodyMode.Chunked => {
            var decoder = ChunkDecoder.new(maxBytes)
            var out = ByteBuffer.new()
            loop {
                if decoder.decode(buf, &mut out)? {
                    return Ok(out.freeze())
                }
                let n = reader.readBlocking(&mut chunk)?
                if n == 0 {
                    return Err(Error.new(ErrorKind.ConnectionClosed, "unexpected EOF in chunked body"))
                }
                buf.extendFromSlice(&chunk[0..n])
            }
        }
        BodyMode.UntilEof => {
            while (buf.len() as uint64) <= maxBytes {
                let n = reader.readBlocking(&mut chunk)?
                if n == 0 {
                    return Ok(buf.split().freeze())
                }
                buf.extendFromSlice(&chunk[0..n])
            }
            Err(Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size"))
        }
    }
}

/// Sends one HTTP/1.1 request over any async `Reader + Writer` (such as a
/// `TcpStream` or an in-memory `io.DuplexStream`) using `Connection: close`.
public async func sendOver<S: Reader + Writer>(
    stream: &mut S,
    req: &Request,
    maxBodyBytes: uint64,
) -> HttpResult<Response> {
    var buf = ByteBuffer.new()
    let (res, _) = sendOverWithBuffer(stream, &mut buf, req, false, maxBodyBytes).await?
    Ok(res)
}

/// Sends one HTTP/1.1 request over `stream`, reusing `readBuf` for persistent
/// keep-alive connections. Returns `(response, keepAlive)`.
public async func sendOverWithBuffer<S: Reader + Writer>(
    stream: &mut S,
    readBuf: &mut ByteBuffer,
    req: &Request,
    keepAlive: bool,
    maxBodyBytes: uint64,
) -> HttpResult<(Response, bool)> {
    let encoded = encodeRequest(req, keepAlive)?
    stream.writeAll(encoded.asSlice()).await?
    stream.flush().await?

    let isHead = req.method == Method.Head
    let head = loop {
        if let Some((h, consumed)) = parseResponseHead(readBuf.asSlice(), isHead)? {
            readBuf.advance(consumed)
            break h
        }
        let n = stream.readBuf(readBuf).await?
        if n == 0 {
            return Err(Error.new(ErrorKind.ConnectionClosed, "connection closed before response headers"))
        }
    }
    let body = readBody(stream, readBuf, head.bodyMode, maxBodyBytes).await?
    let canKeepAlive = keepAlive && shouldKeepAlive(head.version, &head.headers) && head.bodyMode != BodyMode.UntilEof
    Ok((
        Response {
            status: head.status,
            version: head.version,
            headers: head.headers,
            body,
            upgrade: None,
        },
        canKeepAlive,
    ))
}

/// Sends `req` over `stream` as an upgrade request (`Connection: upgrade`).
/// If the server answers `101 Switching Protocols`, returns the response and
/// the stream as an `Upgraded`, with any bytes the server sent after its
/// head. Otherwise returns the response, with its body, and `None`.
///
/// `req` must carry an `upgrade` header naming the protocol.
public async func upgradeOver<S: Reader + Writer + Send + static>(
    var stream: S,
    req: &Request,
    maxBodyBytes: uint64,
) -> HttpResult<(Response, Option<Upgraded>)> {
    if !req.headers.containsKey("upgrade") {
        return Err(Error.new(ErrorKind.InvalidHeader, "an upgrade request needs an `upgrade` header"))
    }
    var withConnection: Request
    let toSend = if req.headers.containsKey("connection") {
        req
    } else {
        withConnection = req.clone().withHeader("connection", "upgrade")
        &withConnection
    }
    let encoded = encodeRequest(toSend, false)?
    stream.writeAll(encoded.asSlice()).await?
    stream.flush().await?

    var readBuf = ByteBuffer.new()
    let head = loop {
        if let Some((h, consumed)) = parseResponseHead(readBuf.asSlice(), false)? {
            readBuf.advance(consumed)
            break h
        }
        let n = stream.readBuf(&mut readBuf).await?
        if n == 0 {
            return Err(Error.new(ErrorKind.ConnectionClosed, "connection closed before response headers"))
        }
    }
    if head.status == StatusCode.SWITCHING_PROTOCOLS {
        let res = Response {
            status: head.status,
            version: head.version,
            headers: head.headers,
            body: Bytes.new(),
            upgrade: None,
        }
        let readAhead = readBuf.split().freeze()
        return Ok((res, Some(Upgraded.new(stream, readAhead))))
    }
    let body = readBody(&mut stream, &mut readBuf, head.bodyMode, maxBodyBytes).await?
    Ok((
        Response {
            status: head.status,
            version: head.version,
            headers: head.headers,
            body,
            upgrade: None,
        },
        None,
    ))
}

func sendOverBlocking<S: BlockingReader + BlockingWriter>(
    stream: &mut S,
    req: &Request,
    maxBodyBytes: uint64,
) -> HttpResult<Response> {
    let encoded = encodeRequest(req, false)?
    stream.writeAllBlocking(encoded.asSlice())?
    stream.flushBlocking()?

    let isHead = req.method == Method.Head
    var readBuf = ByteBuffer.new()
    var chunk: [uint8; 8192] = [0; 8192]
    let head = loop {
        if let Some((h, consumed)) = parseResponseHead(readBuf.asSlice(), isHead)? {
            readBuf.advance(consumed)
            break h
        }
        let n = stream.readBlocking(&mut chunk)?
        if n == 0 {
            return Err(Error.new(ErrorKind.ConnectionClosed, "connection closed before response headers"))
        }
        readBuf.extendFromSlice(&chunk[0..n])
    }
    let body = readBodyBlocking(stream, &mut readBuf, head.bodyMode, maxBodyBytes)?
    Ok(Response {
        status: head.status,
        version: head.version,
        headers: head.headers,
        body,
        upgrade: None,
    })
}

/// Applies redirect rules (RFC 9110 §15.4) given a status code and optional
/// `Location` header, returning the next `Request` or `None` if done.
func nextRedirectParts(req: &Request, status: StatusCode, location: Option<&string>) -> HttpResult<Option<Request>> {
    let code = status.asUint16()
    let isRedirect = code == 301 || code == 302 || code == 303 || code == 307 || code == 308
    if !isRedirect {
        return Ok(None)
    }
    let Some(loc) = location else {
        return Ok(None)
    }
    let nextUrl = req.url.resolve(loc)?
    var nextHeaders = req.headers.clone()
    nextHeaders.remove("host")
    // Drop Authorization when crossing origin (host, port, or scheme).
    if nextUrl.scheme() != req.url.scheme()
        || nextUrl.host() != req.url.host()
        || nextUrl.effectivePort() != req.url.effectivePort()
    {
        nextHeaders.remove("authorization")
    }

    let changeToGet = code == 303 || ((code == 301 || code == 302) && req.method == Method.Post)
    let (nextMethod, nextBody) = if changeToGet {
        nextHeaders.remove("content-length")
        nextHeaders.remove("content-type")
        (Method.Get, Bytes.new())
    } else {
        (req.method.clone(), req.body.clone())
    }

    Ok(Some(Request {
        method: nextMethod,
        url: nextUrl,
        version: req.version,
        headers: nextHeaders,
        body: nextBody,
        tlsInfo: None,
    }))
}

func nextRedirect(req: &Request, res: &Response) -> HttpResult<Option<Request>> {
    nextRedirectParts(req, res.status, res.header("location"))
}

/// How a `Client` handles HTTP redirect responses (`301`, `302`, `303`, `307`, `308`).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum Redirects {
    /// Do not follow redirects; return the 3xx response directly.
    None
    /// Follow up to `n` redirects, returning `ErrorKind.TooManyRedirects` if exceeded.
    Limited(uint)
}

/// Configurable HTTP/1.1 client supporting both async and blocking requests.
@derive(Clone)
public struct Client {
    redirects: Redirects
    timeout: Option<Duration>
    maxBodyBytes: uint64
    tls: Option<tls.ClientConfig>
}

implement Client {
    public func new() -> Client {
        Client {
            redirects: Redirects.Limited(10),
            timeout: None,
            maxBodyBytes: DEFAULT_MAX_BODY_BYTES,
            tls: None,
        }
    }

    /// Sets the redirect policy (`Redirects.None` returns 3xx responses directly;
    /// `Redirects.Limited(n)` follows up to `n` redirects).
    public func withRedirects(var self, policy: Redirects) -> Client {
        self.redirects = policy
        self
    }

    /// Sets the maximum number of redirects to follow. `0` disables redirect
    /// following (`Redirects.None`) so 3xx responses are returned directly.
    public func withMaxRedirects(var self, n: uint) -> Client {
        self.redirects = if n == 0 { Redirects.None } else { Redirects.Limited(n) }
        self
    }

    public func withTimeout(var self, dur: Duration) -> Client {
        self.timeout = Some(dur)
        self
    }

    public func withMaxBodyBytes(var self, n: uint64) -> Client {
        self.maxBodyBytes = n
        self
    }

    /// Uses `config` for `https://` URLs (roots, client certificate, key
    /// log). Without it, `https://` trusts the OS's roots. ALPN is set to
    /// what `http` speaks.
    public func withTls(var self, config: tls.ClientConfig) -> Client {
        self.tls = Some(config)
        self
    }

    func tlsConfig(&self) -> tls.ClientConfig {
        let base = match &self.tls {
            Some(c) => c.clone()
            None => tls.ClientConfig.new()
        }
        base.withAlpn(&["http/1.1"])
    }

    /// Sends `req` asynchronously, following redirects up to `maxRedirects`.
    public async func send(&self, var req: Request) -> HttpResult<Response> {
        var hops: uint = 0
        loop {
            let secure = req.url.scheme() == "https"
            if !secure && req.url.scheme() != "http" {
                return Err(Error.fromString(
                    ErrorKind.UnsupportedScheme,
                    format("unsupported URL scheme `{}`", req.url.scheme()),
                ))
            }
            let addr = req.url.socketAddress()
            let res = match self.timeout {
                Some(dur) => {
                    match task.timeout(dur, self.sendOnceAsync(addr.asStr(), secure, &req)).await {
                        Ok(r) => r?
                        Err(_) => return Err(Error.new(ErrorKind.TimedOut, "HTTP request timed out"))
                    }
                }
                None => self.sendOnceAsync(addr.asStr(), secure, &req).await?
            }
            match self.redirects {
                Redirects.None => return Ok(res)
                Redirects.Limited(limit) => {
                    match nextRedirect(&req, &res)? {
                        Some(next) => {
                            if hops >= limit {
                                return Err(Error.new(ErrorKind.TooManyRedirects, "too many HTTP redirects"))
                            }
                            hops += 1
                            req = next
                        }
                        None => return Ok(res)
                    }
                }
            }
        }
    }

    /// Sends `req` asynchronously and returns a `StreamingResponse` once the
    /// response headers arrive, without buffering the body in memory.
    ///
    /// Follows redirects according to `self.redirects`. The client's timeout
    /// covers connecting, TLS, and reading the response headers (not the full
    /// body transfer).
    public async func sendStreaming(&self, var req: Request) -> HttpResult<StreamingResponse> {
        var hops: uint = 0
        loop {
            let secure = req.url.scheme() == "https"
            if !secure && req.url.scheme() != "http" {
                return Err(Error.fromString(
                    ErrorKind.UnsupportedScheme,
                    format("unsupported URL scheme `{}`", req.url.scheme()),
                ))
            }
            let addr = req.url.socketAddress()
            let res = match self.timeout {
                Some(dur) => {
                    match task.timeout(dur, self.sendStreamingOnceAsync(addr.asStr(), secure, &req)).await {
                        Ok(r) => r?
                        Err(_) => return Err(Error.new(ErrorKind.TimedOut, "HTTP request timed out"))
                    }
                }
                None => self.sendStreamingOnceAsync(addr.asStr(), secure, &req).await?
            }
            match self.redirects {
                Redirects.None => return Ok(res)
                Redirects.Limited(limit) => {
                    match nextRedirectParts(&req, res.status(), res.header("location"))? {
                        Some(next) => {
                            if hops >= limit {
                                return Err(Error.new(ErrorKind.TooManyRedirects, "too many HTTP redirects"))
                            }
                            hops += 1
                            req = next
                        }
                        None => return Ok(res)
                    }
                }
            }
        }
    }

    /// Sends `req` as an upgrade request (it must carry an `upgrade`
    /// header) and returns the response, and the connection if the status
    /// is `101`. Redirects aren't followed. The client's timeout covers
    /// connecting, TLS and the response head.
    ///
    /// ```vertex
    /// let req = Request.get("http://127.0.0.1:8080/chat")?.withHeader("upgrade", "my-protocol")
    /// match client.upgrade(req).await? {
    ///     (_, Some(io)) => { /* speak my-protocol over `io` */ }
    ///     (res, None) => println("refused: {}", res.status())
    /// }
    /// ```
    public async func upgrade(&self, req: Request) -> HttpResult<(Response, Option<Upgraded>)> {
        let secure = req.url.scheme() == "https"
        if !secure && req.url.scheme() != "http" {
            return Err(Error.fromString(
                ErrorKind.UnsupportedScheme,
                format("unsupported URL scheme `{}`", req.url.scheme()),
            ))
        }
        match self.timeout {
            Some(dur) => {
                match task.timeout(dur, self.upgradeOnce(secure, &req)).await {
                    Ok(r) => r
                    Err(_) => Err(Error.new(ErrorKind.TimedOut, "HTTP upgrade timed out"))
                }
            }
            None => self.upgradeOnce(secure, &req).await
        }
    }

    public async func get(&self, url: &string) -> HttpResult<Response> {
        self.send(Request.get(url)?).await
    }

    public async func post(&self, url: &string, body: Bytes) -> HttpResult<Response> {
        self.send(Request.post(url)?.withBody(body)).await
    }

    /// Blocking form of `send`, running without an async runtime.
    public func sendBlocking(&self, var req: Request) -> HttpResult<Response> {
        var hops: uint = 0
        loop {
            let secure = req.url.scheme() == "https"
            if !secure && req.url.scheme() != "http" {
                return Err(Error.fromString(
                    ErrorKind.UnsupportedScheme,
                    format("unsupported URL scheme `{}`", req.url.scheme()),
                ))
            }
            let addr = req.url.socketAddress()
            var stream = TcpStream.connectBlocking(addr.asStr())?
            if let Some(dur) = self.timeout {
                stream.setReadTimeout(Some(dur))?
                stream.setWriteTimeout(Some(dur))?
            }
            let res = if secure {
                var secureStream = self.tlsConfig().connectBlocking(req.url.host(), stream)?
                sendOverBlocking(&mut secureStream, &req, self.maxBodyBytes)?
            } else {
                sendOverBlocking(&mut stream, &req, self.maxBodyBytes)?
            }
            match self.redirects {
                Redirects.None => return Ok(res)
                Redirects.Limited(limit) => {
                    match nextRedirect(&req, &res)? {
                        Some(next) => {
                            if hops >= limit {
                                return Err(Error.new(ErrorKind.TooManyRedirects, "too many HTTP redirects"))
                            }
                            hops += 1
                            req = next
                        }
                        None => return Ok(res)
                    }
                }
            }
        }
    }

    /// Blocking form of `sendStreaming`, running without an async runtime.
    public func sendStreamingBlocking(&self, var req: Request) -> HttpResult<BlockingStreamingResponse> {
        var hops: uint = 0
        loop {
            let secure = req.url.scheme() == "https"
            if !secure && req.url.scheme() != "http" {
                return Err(Error.fromString(
                    ErrorKind.UnsupportedScheme,
                    format("unsupported URL scheme `{}`", req.url.scheme()),
                ))
            }
            let addr = req.url.socketAddress()
            let stream = TcpStream.connectBlocking(addr.asStr())?
            if let Some(dur) = self.timeout {
                stream.setReadTimeout(Some(dur))?
                stream.setWriteTimeout(Some(dur))?
            }
            let res = if secure {
                let secureStream = self.tlsConfig().connectBlocking(req.url.host(), stream)?
                sendStreamingOverBlocking(secureStream, &req)?
            } else {
                sendStreamingOverBlocking(stream, &req)?
            }
            match self.redirects {
                Redirects.None => return Ok(res)
                Redirects.Limited(limit) => {
                    match nextRedirectParts(&req, res.status(), res.header("location"))? {
                        Some(next) => {
                            if hops >= limit {
                                return Err(Error.new(ErrorKind.TooManyRedirects, "too many HTTP redirects"))
                            }
                            hops += 1
                            req = next
                        }
                        None => return Ok(res)
                    }
                }
            }
        }
    }

    public func getBlocking(&self, url: &string) -> HttpResult<Response> {
        self.sendBlocking(Request.get(url)?)
    }
}

implement Debug for Client {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.debugStruct("Client")
            .field("redirects", &self.redirects)
            .field("timeout", &self.timeout)
            .field("maxBodyBytes", &self.maxBodyBytes)
            .field("customTls", &self.tls.isSome())
            .finish()
    }
}

implement Client {
    async func upgradeOnce(&self, secure: bool, req: &Request) -> HttpResult<(Response, Option<Upgraded>)> {
        let addr = req.url.socketAddress()
        let stream = TcpStream.connect(addr.asStr()).await?
        let _ = stream.setNoDelay(true)
        if secure {
            let secureStream = self.tlsConfig().connect(req.url.host(), stream).await?
            let info = Arc.new(secureStream.info().clone())
            let (res, io) = upgradeOver(secureStream, req, self.maxBodyBytes).await?
            Ok((res, io.map(func(u: Upgraded) -> Upgraded { u.withTlsInfo(Some(info)) })))
        } else {
            upgradeOver(stream, req, self.maxBodyBytes).await
        }
    }

    async func sendOnceAsync(&self, addr: &string, secure: bool, req: &Request) -> HttpResult<Response> {
        let stream = TcpStream.connect(addr).await?
        if secure {
            var secureStream = self.tlsConfig().connect(req.url.host(), stream).await?
            sendOver(&mut secureStream, req, self.maxBodyBytes).await
        } else {
            var plain = stream
            sendOver(&mut plain, req, self.maxBodyBytes).await
        }
    }

    async func sendStreamingOnceAsync(&self, addr: &string, secure: bool, req: &Request) -> HttpResult<StreamingResponse> {
        let stream = TcpStream.connect(addr).await?
        if secure {
            let secureStream = self.tlsConfig().connect(req.url.host(), stream).await?
            sendStreamingOver(secureStream, req).await
        } else {
            sendStreamingOver(stream, req).await
        }
    }
}
