// Async and blocking HTTP/1.1 clients built on the sans-I/O codec in `h1.vs`
// and the transport in `transport.vs`.

package http

import { Reader, Writer, BlockingReader, BlockingWriter } from "io"
import { Bytes, ByteBuffer } from "bytes"
import { TcpStream } from "net"
import { Future } from "future"
import { Duration } from "time"
import "task"
import tls from "tls"
import { Arc } from "sync"
import { Debug, Formatter, Error as FmtError } from "fmt"

/// Sends one HTTP/1.1 request over any async `Reader + Writer` (such as a
/// `TcpStream` or an in-memory `io.DuplexStream`) using `Connection: close`.
public async func sendOver<S: Reader + Writer>(
    stream: &mut S,
    req: &Request,
    maxBodyBytes: uint64,
) raises Error -> Response {
    var buf = ByteBuffer.new()
    let (res, _) = sendOverWithBuffer(stream, &mut buf, req, false, maxBodyBytes).await?
    res
}

/// Sends one HTTP/1.1 request over `stream`, reusing `readBuf` for persistent
/// keep-alive connections. Returns `(response, keepAlive)`. Interim `1xx`
/// responses (such as `103 Early Hints`) are skipped.
public async func sendOverWithBuffer<S: Reader + Writer>(
    stream: &mut S,
    readBuf: &mut ByteBuffer,
    req: &Request,
    keepAlive: bool,
    maxBodyBytes: uint64,
) raises Error -> (Response, bool) {
    var wbuf = ByteBuffer.new()
    writeRequest(stream, &mut wbuf, req, keepAlive).await?
    var received = false
    let parsed = readHead(stream, readBuf, req.method == Method.Head, &mut received).await?
    let head = parsed.head
    let body = readBody(stream, readBuf, head.bodyMode, maxBodyBytes).await?
    let canKeepAlive = keepAlive && parsed.keepAlive && head.bodyMode != BodyMode.UntilEof
    (
        Response {
            status: head.status,
            version: head.version,
            headers: head.headers,
            body,
            upgrade: None,
        },
        canKeepAlive,
    )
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
) raises Error -> (Response, Option<Upgraded>) {
    if !req.headers.containsKey("upgrade") {
        raise Error.new(ErrorKind.InvalidHeader, "an upgrade request needs an `upgrade` header")
    }
    var withConnection: Request
    let toSend = if req.headers.containsKey("connection") {
        req
    } else {
        withConnection = req.clone().withHeader("connection", "upgrade")
        &withConnection
    }
    var wbuf = ByteBuffer.new()
    writeRequest(&mut stream, &mut wbuf, toSend, false).await?

    var readBuf = ByteBuffer.new()
    var received = false
    let head = readHead(&mut stream, &mut readBuf, false, &mut received).await?.head
    if head.status == StatusCode.SWITCHING_PROTOCOLS {
        let res = Response {
            status: head.status,
            version: head.version,
            headers: head.headers,
            body: Bytes.new(),
            upgrade: None,
        }
        let readAhead = readBuf.split().freeze()
        return (res, Some(Upgraded.new(stream, readAhead)))
    }
    let body = readBody(&mut stream, &mut readBuf, head.bodyMode, maxBodyBytes).await?
    (
        Response {
            status: head.status,
            version: head.version,
            headers: head.headers,
            body,
            upgrade: None,
        },
        None,
    )
}

/// Awaits `work`, failing with `TimedOut` once `limit`, if any, is up.
async func within<T, Fut: Future<Output = HttpResult<T>>>(limit: Option<Duration>, message: &static string, work: Fut) raises Error -> T {
    let Some(limit) = limit else { return work.await? }
    let result = try { task.timeout(limit, work).await? } except { raise Error.new(ErrorKind.TimedOut, message) }
    result?
}

/// Applies redirect rules (RFC 9110 §15.4) given a status code and optional
/// `Location` header, returning the next `Request` or `None` if done.
func nextRedirectParts(req: &Request, status: StatusCode, location: Option<&string>) raises Error -> Option<Request> {
    let code = status.asUint16()
    let isRedirect = code == 301 || code == 302 || code == 303 || code == 307 || code == 308
    if !isRedirect {
        return None
    }
    let Some(loc) = location else {
        return None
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

    Some(Request {
        method: nextMethod,
        url: nextUrl,
        version: req.version,
        headers: nextHeaders,
        body: nextBody,
        tlsInfo: None,
    })
}

func nextRedirect(req: &Request, res: &Response) raises Error -> Option<Request> {
    nextRedirectParts(req, res.status, res.header("location"))?
}

/// How a `Client` handles HTTP redirect responses (`301`, `302`, `303`, `307`, `308`).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum Redirects {
    /// Do not follow redirects; return the 3xx response directly.
    None
    /// Follow up to `n` redirects, returning `ErrorKind.TooManyRedirects` if exceeded.
    Limited(uint)
}

/// Idle connections kept per host by default.
public const DEFAULT_MAX_IDLE_PER_HOST: uint = 32

/// How long an idle connection is kept by default.
public const DEFAULT_IDLE_TIMEOUT_SECS: uint64 = 90

/// A `Client`'s settings, copied when a builder method changes one.
@derive(Clone)
struct Settings {
    redirects: Redirects
    timeout: Option<Duration>
    maxBodyBytes: uint64
    tls: Option<tls.ClientConfig>
    maxIdlePerHost: uint
    idleTimeout: Duration
}

/// What clones of a `Client` share: its settings, the TLS configuration
/// built from them, its idle connections and its DNS cache.
internal struct ClientInner {
    settings: Settings
    tlsConfig: tls.ClientConfig
    internal pool: Pool
    dns: DnsCache
}

implement ClientInner {
    internal func pooling(&self) -> bool { self.settings.maxIdlePerHost > 0 }
}

/// A connection handed out for one request, and where to return it.
internal struct Lease {
    internal client: Arc<ClientInner>
    internal key: string
    internal wbuf: ByteBuffer
}

implement Lease {
    /// Puts the connection back in the pool, with `buf`, which must be empty.
    internal func release(self, conn: Conn, buf: ByteBuffer) {
        self.client.pool.put(self.key, PooledConn { conn, buf, wbuf: self.wbuf })
    }
}

/// Configurable HTTP/1.1 client supporting both async and blocking requests.
///
/// A `Client` keeps idle connections open for reuse (keep-alive), up to
/// `DEFAULT_MAX_IDLE_PER_HOST` per host for `DEFAULT_IDLE_TIMEOUT_SECS`
/// seconds; clones share them. Create one `Client` and reuse it.
@derive(Clone)
public struct Client {
    inner: Arc<ClientInner>
}

implement Client {
    public func new() -> Client {
        Client.fromSettings(Settings {
            redirects: Redirects.Limited(10),
            timeout: None,
            maxBodyBytes: DEFAULT_MAX_BODY_BYTES,
            tls: None,
            maxIdlePerHost: DEFAULT_MAX_IDLE_PER_HOST,
            idleTimeout: Duration.fromSecs(DEFAULT_IDLE_TIMEOUT_SECS),
        })
    }

    func fromSettings(settings: Settings) -> Client {
        let base = match &settings.tls {
            Some(c) => c.clone()
            None => tls.ClientConfig.new()
        }
        let tlsConfig = base.withAlpn(&["http/1.1"])
        let pool = Pool.new(settings.maxIdlePerHost, settings.idleTimeout)
        Client { inner: Arc.new(ClientInner { settings, tlsConfig, pool, dns: DnsCache.new() }) }
    }

    func settings(&self) -> Settings { self.inner.settings.clone() }

    /// Sets the redirect policy (`Redirects.None` returns 3xx responses directly;
    /// `Redirects.Limited(n)` follows up to `n` redirects).
    public func withRedirects(self, policy: Redirects) -> Client {
        var s = self.settings()
        s.redirects = policy
        Client.fromSettings(s)
    }

    /// Sets the maximum number of redirects to follow. `0` disables redirect
    /// following (`Redirects.None`) so 3xx responses are returned directly.
    public func withMaxRedirects(self, n: uint) -> Client {
        self.withRedirects(if n == 0 { Redirects.None } else { Redirects.Limited(n) })
    }

    public func withTimeout(self, dur: Duration) -> Client {
        var s = self.settings()
        s.timeout = Some(dur)
        Client.fromSettings(s)
    }

    public func withMaxBodyBytes(self, n: uint64) -> Client {
        var s = self.settings()
        s.maxBodyBytes = n
        Client.fromSettings(s)
    }

    /// Uses `config` for `https://` URLs (roots, client certificate, key
    /// log). Without it, `https://` trusts the OS's roots. ALPN is set to
    /// what `http` speaks.
    public func withTls(self, config: tls.ClientConfig) -> Client {
        var s = self.settings()
        s.tls = Some(config)
        Client.fromSettings(s)
    }

    /// Turns connection reuse on (the default) or off. Off, every request
    /// opens a connection and sends `Connection: close`.
    public func withPool(self, on: bool) -> Client {
        var s = self.settings()
        s.maxIdlePerHost = if on { DEFAULT_MAX_IDLE_PER_HOST } else { 0 }
        Client.fromSettings(s)
    }

    /// Keeps at most `n` idle connections per host; `0` turns reuse off.
    public func withMaxIdlePerHost(self, n: uint) -> Client {
        var s = self.settings()
        s.maxIdlePerHost = n
        Client.fromSettings(s)
    }

    /// Closes idle connections after `dur`.
    public func withIdleTimeout(self, dur: Duration) -> Client {
        var s = self.settings()
        s.idleTimeout = dur
        Client.fromSettings(s)
    }

    /// Closes the idle connections this client (and its clones) hold.
    public func closeIdle(&self) {
        self.inner.pool.clear()
    }

    /// Sends `req` asynchronously, following redirects up to `maxRedirects`.
    public async func send(&self, var req: Request) raises Error -> Response {
        var hops: uint = 0
        loop {
            let secure = checkScheme(&req)?
            let response = self.exchange(secure, &req)
            let res = within(self.inner.settings.timeout, "HTTP request timed out", response).await?
            match self.inner.settings.redirects {
                Redirects.None => return res
                Redirects.Limited(limit) => {
                    match nextRedirect(&req, &res)? {
                        Some(next) => {
                            if hops >= limit {
                                raise Error.new(ErrorKind.TooManyRedirects, "too many HTTP redirects")
                            }
                            hops += 1
                            req = next
                        }
                        None => return res
                    }
                }
            }
        }
    }

    /// Sends `req` asynchronously and returns a `StreamingResponse` once the
    /// response headers arrive, without buffering the body in memory. Once
    /// the body has been read to its end, the connection goes back to the
    /// pool.
    ///
    /// Follows redirects according to `self.redirects`. The client's timeout
    /// covers connecting, TLS, and reading the response headers (not the full
    /// body transfer).
    public async func sendStreaming(&self, var req: Request) raises Error -> StreamingResponse {
        var hops: uint = 0
        loop {
            let secure = checkScheme(&req)?
            let response = self.exchangeStreaming(secure, &req)
            let res = within(self.inner.settings.timeout, "HTTP request timed out", response).await?
            match self.inner.settings.redirects {
                Redirects.None => return res
                Redirects.Limited(limit) => {
                    match nextRedirectParts(&req, res.status(), res.header("location"))? {
                        Some(next) => {
                            if hops >= limit {
                                raise Error.new(ErrorKind.TooManyRedirects, "too many HTTP redirects")
                            }
                            hops += 1
                            req = next
                        }
                        None => return res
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
    public async func upgrade(&self, req: Request) raises Error -> (Response, Option<Upgraded>) {
        let secure = checkScheme(&req)?
        within(self.inner.settings.timeout, "HTTP upgrade timed out", self.upgradeOnce(secure, &req)).await?
    }

    public async func get(&self, url: &string) raises Error -> Response {
        self.send(Request.get(url)?).await?
    }

    public async func post(&self, url: &string, body: Bytes) raises Error -> Response {
        self.send(Request.post(url)?.withBody(body)).await?
    }

    /// Blocking form of `send`, running without an async runtime.
    public func sendBlocking(&self, var req: Request) raises Error -> Response {
        var hops: uint = 0
        loop {
            let secure = checkScheme(&req)?
            let res = self.exchangeBlocking(secure, &req)?
            match self.inner.settings.redirects {
                Redirects.None => return res
                Redirects.Limited(limit) => {
                    match nextRedirect(&req, &res)? {
                        Some(next) => {
                            if hops >= limit {
                                raise Error.new(ErrorKind.TooManyRedirects, "too many HTTP redirects")
                            }
                            hops += 1
                            req = next
                        }
                        None => return res
                    }
                }
            }
        }
    }

    /// Blocking form of `sendStreaming`, running without an async runtime.
    public func sendStreamingBlocking(&self, var req: Request) raises Error -> BlockingStreamingResponse {
        var hops: uint = 0
        loop {
            let secure = checkScheme(&req)?
            let res = self.exchangeStreamingBlocking(secure, &req)?
            match self.inner.settings.redirects {
                Redirects.None => return res
                Redirects.Limited(limit) => {
                    match nextRedirectParts(&req, res.status(), res.header("location"))? {
                        Some(next) => {
                            if hops >= limit {
                                raise Error.new(ErrorKind.TooManyRedirects, "too many HTTP redirects")
                            }
                            hops += 1
                            req = next
                        }
                        None => return res
                    }
                }
            }
        }
    }

    public func getBlocking(&self, url: &string) raises Error -> Response {
        self.sendBlocking(Request.get(url)?)?
    }
}

implement Debug for Client {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        let s = &self.inner.settings
        f.debugStruct("Client")
            .field("redirects", &s.redirects)
            .field("timeout", &s.timeout)
            .field("maxBodyBytes", &s.maxBodyBytes)
            .field("customTls", &s.tls.isSome())
            .field("maxIdlePerHost", &s.maxIdlePerHost)
            .finish()?
    }
}

/// Whether `req` is `https`, refusing schemes other than `http`.
func checkScheme(req: &Request) raises Error -> bool {
    let scheme = req.url.scheme()
    if scheme == "https" {
        return true
    }
    if scheme != "http" {
        raise Error.fromString(ErrorKind.UnsupportedScheme, format("unsupported URL scheme `{scheme}`"))
    }
    false
}

/// Whether a failed exchange may be retried on a new connection: the
/// connection was reused (so the peer may have closed it while idle),
/// nothing of the response arrived, and the request is safe to repeat.
func canRetry(reused: bool, received: bool, req: &Request) -> bool {
    reused && !received && isIdempotent(&req.method)
}

implement Client {
    /// A new connection to `req`'s server.
    async func connect(&self, secure: bool, req: &Request) raises Error -> Conn {
        let addrs = self.inner.dns.resolve(req.url.host(), req.url.effectivePort()).await?
        let stream = TcpStream.connect(addrs.asSlice()).await?
        if addrs.len() > 1 {
            if let Ok(peer) = stream.remoteAddress() {
                self.inner.dns.preferAddress(req.url.host(), peer.ip())
            }
        }
        let _ = stream.setNoDelay(true)
        if self.inner.pooling() {
            let _ = stream.setKeepAlive(Some(pooledKeepAlive()))
        }
        if secure {
            Conn.Tls(self.inner.tlsConfig.connect(req.url.host(), stream).await?)
        } else {
            Conn.Plain(stream)
        }
    }

    /// Blocking `connect`, with the client's timeout on reads and writes.
    func connectBlocking(&self, secure: bool, req: &Request) raises Error -> Conn {
        let addrs = self.inner.dns.resolveBlocking(req.url.host(), req.url.effectivePort())?
        let stream = TcpStream.connectBlocking(addrs.asSlice())?
        if addrs.len() > 1 {
            if let Ok(peer) = stream.remoteAddress() {
                self.inner.dns.preferAddress(req.url.host(), peer.ip())
            }
        }
        let _ = stream.setNoDelay(true)
        if self.inner.pooling() {
            let _ = stream.setKeepAlive(Some(pooledKeepAlive()))
        }
        if let Some(dur) = self.inner.settings.timeout {
            stream.setReadTimeout(Some(dur))?
            stream.setWriteTimeout(Some(dur))?
        }
        if secure {
            Conn.Tls(self.inner.tlsConfig.connectBlocking(req.url.host(), stream)?)
        } else {
            Conn.Plain(stream)
        }
    }

    /// An idle connection from the pool (`true`), or a new one.
    async func checkout(&self, key: &string, secure: bool, req: &Request) raises Error -> (PooledConn, bool) {
        if self.inner.pooling() {
            if let Some(pc) = self.inner.pool.take(key) {
                return (pc, true)
            }
        }
        (PooledConn.new(self.connect(secure, req).await?), false)
    }

    func checkoutBlocking(&self, key: &string, secure: bool, req: &Request) raises Error -> (PooledConn, bool) {
        if self.inner.pooling() {
            if let Some(pc) = self.inner.pool.take(key) {
                return (pc, true)
            }
        }
        (PooledConn.new(self.connectBlocking(secure, req)?), false)
    }

    /// Sends `req` on `pc` and reads the whole response. Also returns
    /// whether the connection may be reused.
    async func roundTrip(&self, pc: &mut PooledConn, req: &Request, received: &mut bool) raises Error -> (Response, bool) {
        let keepAlive = self.inner.pooling()
        writeRequest(&mut pc.conn, &mut pc.wbuf, req, keepAlive).await?
        let parsed = readHead(&mut pc.conn, &mut pc.buf, req.method == Method.Head, received).await?
        let head = parsed.head
        let body = readBody(&mut pc.conn, &mut pc.buf, head.bodyMode, self.inner.settings.maxBodyBytes).await?
        let reusable = keepAlive && parsed.keepAlive && head.bodyMode != BodyMode.UntilEof && pc.buf.isEmpty()
        let res = Response { status: head.status, version: head.version, headers: head.headers, body, upgrade: None }
        (res, reusable)
    }

    func roundTripBlocking(&self, pc: &mut PooledConn, req: &Request, received: &mut bool) raises Error -> (Response, bool) {
        let keepAlive = self.inner.pooling()
        writeRequestBlocking(&mut pc.conn, &mut pc.wbuf, req, keepAlive)?
        let parsed = readHeadBlocking(&mut pc.conn, &mut pc.buf, req.method == Method.Head, received)?
        let head = parsed.head
        let body = readBodyBlocking(&mut pc.conn, &mut pc.buf, head.bodyMode, self.inner.settings.maxBodyBytes)?
        let reusable = keepAlive && parsed.keepAlive && head.bodyMode != BodyMode.UntilEof && pc.buf.isEmpty()
        let res = Response { status: head.status, version: head.version, headers: head.headers, body, upgrade: None }
        (res, reusable)
    }

    /// One request and its whole response, on a pooled connection.
    async func exchange(&self, secure: bool, req: &Request) raises Error -> Response {
        let key = poolKey(&req.url, false)
        var retried = false
        loop {
            let (pc0, reused) = self.checkout(&key, secure, req).await?
            var pc = pc0
            var received = false
            match self.roundTrip(&mut pc, req, &mut received).await {
                Ok((res, reusable)) => {
                    if reusable {
                        self.inner.pool.put(key, pc)
                    }
                    return res
                }
                Err(e) => {
                    if !retried && canRetry(reused, received, req) {
                        retried = true
                        continue
                    }
                    raise e
                }
            }
        }
    }

    func exchangeBlocking(&self, secure: bool, req: &Request) raises Error -> Response {
        let key = poolKey(&req.url, true)
        var retried = false
        loop {
            let (pc0, reused) = self.checkoutBlocking(&key, secure, req)?
            var pc = pc0
            var received = false
            match self.roundTripBlocking(&mut pc, req, &mut received) {
                Ok((res, reusable)) => {
                    if reusable {
                        self.inner.pool.put(key, pc)
                    }
                    return res
                }
                Err(e) => {
                    if !retried && canRetry(reused, received, req) {
                        retried = true
                        continue
                    }
                    raise e
                }
            }
        }
    }

    /// One request, returning once the response head arrives.
    async func exchangeStreaming(&self, secure: bool, req: &Request) raises Error -> StreamingResponse {
        let key = poolKey(&req.url, false)
        let keepAlive = self.inner.pooling()
        var retried = false
        loop {
            let (pc0, reused) = self.checkout(&key, secure, req).await?
            var pc = pc0
            var received = false
            let sent = writeRequest(&mut pc.conn, &mut pc.wbuf, req, keepAlive).await
            let head = match sent {
                Ok(()) => readHead(&mut pc.conn, &mut pc.buf, req.method == Method.Head, &mut received).await
                Err(e) => Err(e)
            }
            match head {
                Ok(parsed) => {
                    let lease = if keepAlive && parsed.keepAlive && parsed.head.bodyMode != BodyMode.UntilEof {
                        Some(Lease { client: self.inner.clone(), key, wbuf: pc.wbuf })
                    } else {
                        None
                    }
                    return StreamingResponse.fromConn(parsed.head, pc.conn, pc.buf, lease)
                }
                Err(e) => {
                    if !retried && canRetry(reused, received, req) {
                        retried = true
                        continue
                    }
                    raise e
                }
            }
        }
    }

    func exchangeStreamingBlocking(&self, secure: bool, req: &Request) raises Error -> BlockingStreamingResponse {
        let key = poolKey(&req.url, true)
        let keepAlive = self.inner.pooling()
        var retried = false
        loop {
            let (pc0, reused) = self.checkoutBlocking(&key, secure, req)?
            var pc = pc0
            var received = false
            let sent = writeRequestBlocking(&mut pc.conn, &mut pc.wbuf, req, keepAlive)
            let head = match sent {
                Ok(()) => readHeadBlocking(&mut pc.conn, &mut pc.buf, req.method == Method.Head, &mut received)
                Err(e) => Err(e)
            }
            match head {
                Ok(parsed) => {
                    let lease = if keepAlive && parsed.keepAlive && parsed.head.bodyMode != BodyMode.UntilEof {
                        Some(Lease { client: self.inner.clone(), key, wbuf: pc.wbuf })
                    } else {
                        None
                    }
                    return BlockingStreamingResponse.fromConn(parsed.head, pc.conn, pc.buf, lease)
                }
                Err(e) => {
                    if !retried && canRetry(reused, received, req) {
                        retried = true
                        continue
                    }
                    raise e
                }
            }
        }
    }

    async func upgradeOnce(&self, secure: bool, req: &Request) raises Error -> (Response, Option<Upgraded>) {
        let conn = self.connect(secure, req).await?
        match conn {
            Conn.Tls(secureStream) => {
                let info = Arc.new(secureStream.info().clone())
                let (res, io) = upgradeOver(secureStream, req, self.inner.settings.maxBodyBytes).await?
                (res, io.map(func(u: Upgraded) -> Upgraded { u.withTlsInfo(Some(info)) }))
            }
            Conn.Plain(stream) => upgradeOver(stream, req, self.inner.settings.maxBodyBytes).await?
        }
    }
}
