// The client's transport: one connection type for plain and TLS sockets,
// the response head and body readers, the request writer, a small DNS
// cache, and the keep-alive connection pool `Client` draws from.

package http

import io from "io"
import { Reader, Writer, BlockingReader, BlockingWriter, Slice as IoSlice } from "io"
import { Bytes, ByteBuffer } from "bytes"
import { TcpStream, KeepAlive, IpAddress, SocketAddress } from "net"
import "net"
import { Instant, Duration } from "time"
import { Mutex, Arc } from "sync"
import { HashMap } from "collections"
import "thread"
import tls from "tls"
import { copyNonoverlapping } from "ptr"
import { fromRawPartsMut } from "slice"

/// How many interim (`1xx`) responses are skipped before giving up.
const MAX_INTERIM_RESPONSES: uint = 16

/// Bodies up to this size are read in the connection's buffer and copied
/// out; larger ones get a buffer of their own, read into directly.
const SMALL_BODY: uint = 64 * 1024

/// How much to ask for in one read when streaming a large body.
const READ_SIZE: uint = 256 * 1024

/// The connection buffer a new connection starts with.
const CONN_BUFFER: uint = 16 * 1024

/// A client connection: plain TCP, or TLS over TCP.
internal enum Conn {
    Plain(TcpStream)
    Tls(tls.Stream<TcpStream>)
}

implement Conn {
    internal func tcp(&self) -> &TcpStream {
        match self {
            Conn.Plain(s) => s
            Conn.Tls(s) => s.getRef()
        }
    }

    /// Whether an idle connection still looks usable: the peer hasn't
    /// closed it and, for plain HTTP, hasn't sent anything unasked. (A TLS
    /// peer may send session tickets; the TLS layer reads those.)
    internal func looksAlive(&self) -> bool {
        let tcp = self.tcp()
        if tcp.setNonBlocking(true).isErr() {
            return false
        }
        var probe: [uint8; 1] = [0; 1]
        let peeked = tcp.peekBlocking(&mut probe)
        let _ = tcp.setNonBlocking(false)
        match peeked {
            Ok(0) => false
            Ok(_) => match self {
                Conn.Plain(_) => false
                Conn.Tls(_) => true
            }
            Err(e) => e.kind() == io.ErrorKind.WouldBlock
        }
    }

    internal func tlsInfo(&self) -> Option<tls.ConnectionInfo> {
        match self {
            Conn.Plain(_) => None
            Conn.Tls(s) => Some(s.info().clone())
        }
    }
}

implement Reader for Conn {
    async func read(&mut self, buf: &mut [uint8]) raises io.Error -> uint {
        match self {
            Conn.Plain(s) => s.read(buf).await?
            Conn.Tls(s) => s.read(buf).await?
        }
    }

    async func readBuf(&mut self, buf: &mut ByteBuffer) raises io.Error -> uint {
        match self {
            Conn.Plain(s) => s.readBuf(buf).await?
            Conn.Tls(s) => s.readBuf(buf).await?
        }
    }
}

implement Writer for Conn {
    async func write(&mut self, buf: &[uint8]) raises io.Error -> uint {
        match self {
            Conn.Plain(s) => s.write(buf).await?
            Conn.Tls(s) => s.write(buf).await?
        }
    }

    async func writeVectored(&mut self, bufs: &[IoSlice]) raises io.Error -> uint {
        match self {
            Conn.Plain(s) => s.writeVectored(bufs).await?
            Conn.Tls(s) => s.writeVectored(bufs).await?
        }
    }

    async func flush(&mut self) raises io.Error {
        match self {
            Conn.Plain(s) => s.flush().await?
            Conn.Tls(s) => s.flush().await?
        }
    }

    async func close(&mut self) raises io.Error {
        match self {
            Conn.Plain(s) => s.close().await?
            Conn.Tls(s) => s.close().await?
        }
    }
}

implement BlockingReader for Conn {
    func readBlocking(&mut self, buf: &mut [uint8]) raises io.Error -> uint {
        match self {
            Conn.Plain(s) => s.readBlocking(buf)?
            Conn.Tls(s) => s.readBlocking(buf)?
        }
    }
}

implement BlockingWriter for Conn {
    func writeBlocking(&mut self, buf: &[uint8]) raises io.Error -> uint {
        match self {
            Conn.Plain(s) => s.writeBlocking(buf)?
            Conn.Tls(s) => s.writeBlocking(buf)?
        }
    }

    func flushBlocking(&mut self) raises io.Error {
        match self {
            Conn.Plain(s) => s.flushBlocking()?
            Conn.Tls(s) => s.flushBlocking()?
        }
    }
}

/// A connection with the buffers that go with it from request to request.
internal struct PooledConn {
    internal conn: Conn
    /// Bytes read from the connection and not yet used.
    internal buf: ByteBuffer
    /// Where requests are encoded.
    internal wbuf: ByteBuffer
}

implement PooledConn {
    internal func new(conn: Conn) -> PooledConn {
        PooledConn { conn, buf: ByteBuffer.withCapacity(CONN_BUFFER), wbuf: ByteBuffer.withCapacity(1024) }
    }
}

// ----------------------------------------------------------------------
// Reading into a buffer's spare capacity
// ----------------------------------------------------------------------

/// Reads at most `limit` bytes into `buf`'s spare capacity, reserving
/// `want` more first if it has none. Readers here only write the slice
/// they are given, so it needn't be zeroed.
async func readSpare<R: Reader>(reader: &mut R, buf: &mut ByteBuffer, limit: uint, want: uint) raises io.Error -> uint {
    let spareNow = buf.spareCapacity()
    if spareNow < limit && spareNow < 16384 {
        buf.reserve(want)
    }
    let spare = unsafe { buf.spareCapacityMut() }
    let n = if spare.len() < limit { spare.len() } else { limit }
    let got = reader.read(&mut spare[..n]).await?
    unsafe { buf.advanceMut(got) }
    got
}

/// Blocking `readSpare`.
func readSpareBlocking<R: BlockingReader>(reader: &mut R, buf: &mut ByteBuffer, limit: uint, want: uint) raises io.Error -> uint {
    let spareNow = buf.spareCapacity()
    if spareNow < limit && spareNow < 16384 {
        buf.reserve(want)
    }
    let spare = unsafe { buf.spareCapacityMut() }
    let n = if spare.len() < limit { spare.len() } else { limit }
    let got = reader.readBlocking(&mut spare[..n])?
    unsafe { buf.advanceMut(got) }
    got
}

/// Makes sure `buf` has room for a read of a useful size.
func roomForHead(buf: &mut ByteBuffer) {
    if buf.spareCapacity() < 2048 {
        buf.reserve(CONN_BUFFER)
    }
}

// ----------------------------------------------------------------------
// Growing body buffers
// ----------------------------------------------------------------------

/// A body of unknown length, in a `Vec` so that growing it can use
/// `realloc` (which moves large blocks without copying) and freezing it
/// into `Bytes` copies nothing.
internal struct GrowBuf {
    v: Vec<uint8>
}

implement GrowBuf {
    internal func new() -> GrowBuf { GrowBuf { v: Vec.new() } }

    internal func withCapacity(n: uint) -> GrowBuf { GrowBuf { v: Vec.withCapacity(n) } }

    internal func len(&self) -> uint { self.v.len() }

    /// Spare capacity to read into, growing first if it is small.
    internal func spare(&mut self, limit: uint) -> &mut [uint8] {
        let len = self.v.len()
        let room = self.v.capacity() - len
        if room < limit && room < 16384 {
            let more = if len < READ_SIZE { READ_SIZE } else { len }
            self.v.reserve(more)
        }
        let room = self.v.capacity() - len
        let n = if room < limit { room } else { limit }
        unsafe { fromRawPartsMut(self.v.asMutPtr().add(len), n) }
    }

    /// Counts `n` bytes written to `spare` as filled.
    internal func filled(&mut self, n: uint) {
        let len = self.v.len()
        unsafe { self.v.setLen(len + n) }
    }

    internal func extendFromSlice(&mut self, data: &[uint8]) {
        let n = data.len()
        if n == 0 {
            return
        }
        self.v.reserve(n)
        let len = self.v.len()
        unsafe {
            copyNonoverlapping(data.asPtr(), self.v.asMutPtr().add(len), n)
            self.v.setLen(len + n)
        }
    }

    internal func freeze(self) -> Bytes { Bytes.fromVec(self.v) }
}

// ----------------------------------------------------------------------
// Response heads
// ----------------------------------------------------------------------

/// Copies the head out of `buf` (so the connection's buffer isn't pinned by
/// the response's headers) and parses it. `None` for an interim response,
/// which is skipped.
func takeHead(buf: &mut ByteBuffer, end: uint, isHead: bool, interim: &mut uint) raises Error -> Option<ParsedResponseHead> {
    let raw = Bytes.copyFromSlice(&buf.asSlice()[0..end])
    buf.advance(end)
    let parsed = parseResponseHeadBytes(raw, isHead)?
    let status = parsed.head.status
    if status.isInformational() && status != StatusCode.SWITCHING_PROTOCOLS {
        *interim += 1
        if *interim > MAX_INTERIM_RESPONSES {
            raise Error.new(ErrorKind.InvalidHttp, "too many interim (1xx) responses")
        }
        return None
    }
    Some(parsed)
}

/// Reads the response head, skipping interim `1xx` responses other than
/// `101 Switching Protocols`. Sets `*received` once any byte arrives.
internal async func readHead<S: Reader>(
    stream: &mut S,
    buf: &mut ByteBuffer,
    isHead: bool,
    received: &mut bool,
) raises Error -> ParsedResponseHead {
    var interim: uint = 0
    var searched: uint = 0
    loop {
        if let Some(end) = findHeaderEndFrom(buf.asSlice(), searched) {
            searched = 0
            if let Some(parsed) = takeHead(buf, end, isHead, &mut interim)? {
                return parsed
            }
            continue
        }
        if buf.len() > MAX_HEADER_BYTES {
            raise Error.new(ErrorKind.BodyTooLarge, "HTTP response headers exceed maximum size")
        }
        searched = buf.len()
        roomForHead(buf)
        let n = stream.readBuf(buf).await?
        if n == 0 {
            raise Error.new(ErrorKind.ConnectionClosed, "connection closed before response headers")
        }
        *received = true
    }
}

/// Blocking `readHead`.
internal func readHeadBlocking<S: BlockingReader>(
    stream: &mut S,
    buf: &mut ByteBuffer,
    isHead: bool,
    received: &mut bool,
) raises Error -> ParsedResponseHead {
    var interim: uint = 0
    var searched: uint = 0
    loop {
        if let Some(end) = findHeaderEndFrom(buf.asSlice(), searched) {
            searched = 0
            if let Some(parsed) = takeHead(buf, end, isHead, &mut interim)? {
                return parsed
            }
            continue
        }
        if buf.len() > MAX_HEADER_BYTES {
            raise Error.new(ErrorKind.BodyTooLarge, "HTTP response headers exceed maximum size")
        }
        searched = buf.len()
        roomForHead(buf)
        let n = readSpareBlocking(stream, buf, uint.MAX, CONN_BUFFER)?
        if n == 0 {
            raise Error.new(ErrorKind.ConnectionClosed, "connection closed before response headers")
        }
        *received = true
    }
}

// ----------------------------------------------------------------------
// Bodies
// ----------------------------------------------------------------------

/// A buffer for a large body of `need` bytes, with what `buf` already holds
/// of it moved over. Capacity is capped so a false `Content-Length` under
/// a raised `maxBodyBytes` can't claim much memory before data arrives.
func largeBodyBuffer(buf: &mut ByteBuffer, need: uint) -> ByteBuffer {
    let first = if need > DEFAULT_MAX_BODY_BYTES as uint { DEFAULT_MAX_BODY_BYTES as uint } else { need }
    var body = ByteBuffer.withCapacity(first)
    let have = if buf.len() < need { buf.len() } else { need }
    body.extendFromSlice(&buf.asSlice()[0..have])
    buf.advance(have)
    body
}

/// How much more room to give a body buffer that is full.
func growBy(body: &ByteBuffer, need: uint) -> uint {
    let left = need - body.len()
    let double = if body.len() > 0 { body.len() } else { READ_SIZE }
    if left < double { left } else { double }
}

func checkFixed(expected: uint64, maxBytes: uint64) raises Error -> uint {
    if expected > maxBytes {
        raise Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size")
    }
    expected as uint
}

func eofInBody() -> Error {
    Error.new(ErrorKind.ConnectionClosed, "unexpected EOF while reading body")
}

func eofInChunked() -> Error {
    Error.new(ErrorKind.ConnectionClosed, "unexpected EOF in chunked body")
}

/// Reads an HTTP body asynchronously according to `mode`, leaving any
/// trailing bytes (e.g. a pipelined or next keep-alive message) in `buf`.
internal async func readBody<R: Reader>(
    reader: &mut R,
    buf: &mut ByteBuffer,
    mode: BodyMode,
    maxBytes: uint64,
) raises Error -> Bytes {
    match mode {
        BodyMode.Empty => Bytes.new()
        BodyMode.Fixed(expected) => {
            let need = checkFixed(expected, maxBytes)?
            if need <= SMALL_BODY {
                if buf.len() < need {
                    buf.reserve(need - buf.len())
                }
                while buf.len() < need {
                    if reader.readBuf(buf).await? == 0 {
                        raise eofInBody()
                    }
                }
                let body = Bytes.copyFromSlice(&buf.asSlice()[0..need])
                buf.advance(need)
                return body
            }
            var body = largeBodyBuffer(buf, need)
            while body.len() < need {
                let want = growBy(&body, need)
                let left = need - body.len()
                if readSpare(reader, &mut body, left, want).await? == 0 {
                    raise eofInBody()
                }
            }
            body.freeze()
        }
        BodyMode.Chunked => {
            var decoder = ChunkDecoder.new(maxBytes)
            var out = GrowBuf.new()
            loop {
                match decoder.frame(buf)? {
                    ChunkStep.Done => return out.freeze()
                    ChunkStep.Data(rem) => {
                        if !buf.isEmpty() {
                            let take = if buf.len() < rem { buf.len() } else { rem }
                            out.extendFromSlice(&buf.asSlice()[0..take])
                            buf.advance(take)
                            decoder.took(take)
                        } else {
                            // Read the chunk's data straight into the body.
                            let got = reader.read(out.spare(rem)).await?
                            if got == 0 {
                                raise eofInChunked()
                            }
                            out.filled(got)
                            decoder.took(got)
                        }
                    }
                    ChunkStep.NeedMore => {
                        roomForHead(buf)
                        if reader.readBuf(buf).await? == 0 {
                            raise eofInChunked()
                        }
                    }
                }
            }
        }
        BodyMode.UntilEof => {
            var out = GrowBuf.new()
            out.extendFromSlice(buf.asSlice())
            buf.clear()
            loop {
                if (out.len() as uint64) > maxBytes {
                    raise Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size")
                }
                let got = reader.read(out.spare(uint.MAX)).await?
                if got == 0 {
                    return out.freeze()
                }
                out.filled(got)
            }
        }
    }
}

/// Blocking counterpart to `readBody`.
internal func readBodyBlocking<R: BlockingReader>(
    reader: &mut R,
    buf: &mut ByteBuffer,
    mode: BodyMode,
    maxBytes: uint64,
) raises Error -> Bytes {
    match mode {
        BodyMode.Empty => Bytes.new()
        BodyMode.Fixed(expected) => {
            let need = checkFixed(expected, maxBytes)?
            if need <= SMALL_BODY {
                if buf.len() < need {
                    buf.reserve(need - buf.len())
                }
                while buf.len() < need {
                    if readSpareBlocking(reader, buf, uint.MAX, CONN_BUFFER)? == 0 {
                        raise eofInBody()
                    }
                }
                let body = Bytes.copyFromSlice(&buf.asSlice()[0..need])
                buf.advance(need)
                return body
            }
            var body = largeBodyBuffer(buf, need)
            while body.len() < need {
                let want = growBy(&body, need)
                let left = need - body.len()
                if readSpareBlocking(reader, &mut body, left, want)? == 0 {
                    raise eofInBody()
                }
            }
            body.freeze()
        }
        BodyMode.Chunked => {
            var decoder = ChunkDecoder.new(maxBytes)
            var out = GrowBuf.new()
            loop {
                match decoder.frame(buf)? {
                    ChunkStep.Done => return out.freeze()
                    ChunkStep.Data(rem) => {
                        if !buf.isEmpty() {
                            let take = if buf.len() < rem { buf.len() } else { rem }
                            out.extendFromSlice(&buf.asSlice()[0..take])
                            buf.advance(take)
                            decoder.took(take)
                        } else {
                            // Read the chunk's data straight into the body.
                            let got = reader.readBlocking(out.spare(rem))?
                            if got == 0 {
                                raise eofInChunked()
                            }
                            out.filled(got)
                            decoder.took(got)
                        }
                    }
                    ChunkStep.NeedMore => {
                        roomForHead(buf)
                        if readSpareBlocking(reader, buf, uint.MAX, CONN_BUFFER)? == 0 {
                            raise eofInChunked()
                        }
                    }
                }
            }
        }
        BodyMode.UntilEof => {
            var out = GrowBuf.new()
            out.extendFromSlice(buf.asSlice())
            buf.clear()
            loop {
                if (out.len() as uint64) > maxBytes {
                    raise Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size")
                }
                let got = reader.readBlocking(out.spare(uint.MAX))?
                if got == 0 {
                    return out.freeze()
                }
                out.filled(got)
            }
        }
    }
}

// ----------------------------------------------------------------------
// Requests
// ----------------------------------------------------------------------

/// Encodes `req` into `wbuf` and sends it, with a large body sent from
/// `req.body` by `writev` instead of being copied.
internal async func writeRequest<S: Writer>(stream: &mut S, wbuf: &mut ByteBuffer, req: &Request, keepAlive: bool) raises Error {
    wbuf.clear()
    if encodeRequestInto(wbuf, req, keepAlive, false)? {
        writeAllTwo(stream, wbuf.asSlice(), req.body.asSlice()).await?
    } else {
        stream.writeAll(wbuf.asSlice()).await?
    }
    stream.flush().await?
}

/// Blocking `writeRequest`.
internal func writeRequestBlocking<S: BlockingWriter>(stream: &mut S, wbuf: &mut ByteBuffer, req: &Request, keepAlive: bool) raises Error {
    wbuf.clear()
    if encodeRequestInto(wbuf, req, keepAlive, false)? {
        stream.writeAllBlocking(wbuf.asSlice())?
        stream.writeAllBlocking(req.body.asSlice())?
    } else {
        stream.writeAllBlocking(wbuf.asSlice())?
    }
    stream.flushBlocking()?
}

/// Whether a request may be sent again after a reused connection turned
/// out to be closed (RFC 9110 §9.2.2).
internal func isIdempotent(method: &Method) -> bool {
    *method == Method.Get || *method == Method.Head || *method == Method.Put
        || *method == Method.Delete || *method == Method.Options || *method == Method.Trace
}

// ----------------------------------------------------------------------
// DNS cache
// ----------------------------------------------------------------------

/// How long a host name's addresses are reused.
const DNS_TTL_SECS: uint64 = 60

struct DnsEntry {
    addrs: Vec<IpAddress>
    at: Instant
}

/// Host names resolved recently, so new connections skip `getaddrinfo`.
internal struct DnsCache {
    entries: Mutex<HashMap<string, DnsEntry>>
}

implement DnsCache {
    internal func new() -> DnsCache {
        DnsCache { entries: Mutex.new(HashMap.new()) }
    }

    func cached(&self, host: &string) -> Option<Vec<IpAddress>> {
        let entries = self.entries.lock()
        match entries.get(host) {
            Some(e) if e.at.elapsed() < Duration.fromSecs(DNS_TTL_SECS) => Some(e.addrs.clone())
            _ => None
        }
    }

    func store(&self, host: &string, addrs: &Vec<IpAddress>) {
        var entries = self.entries.lock()
        if entries.len() > 1024 {
            entries.clear()
        }
        entries.insert(string.from(host), DnsEntry { addrs: addrs.clone(), at: Instant.now() })
    }

    /// Moves `ip` to the front of `host`'s cached addresses, once a
    /// connection to it worked, so later connections try it first instead
    /// of first waiting on an address that failed (such as `::1` for a
    /// server that listens on IPv4 only).
    internal func preferAddress(&self, host: &string, ip: IpAddress) {
        var entries = self.entries.lock()
        if let Some(e) = entries.getMut(host) {
            var i: uint = 0
            while i < e.addrs.len() {
                if e.addrs[i] == ip {
                    if i > 0 {
                        let found = e.addrs.remove(i)
                        e.addrs.insert(0, found)
                    }
                    return
                }
                i += 1
            }
        }
    }

    /// The socket addresses for `host` and `port`: an IP address as is,
    /// a name from the cache or a fresh lookup.
    internal async func resolve(&self, host: &string, port: uint16) raises Error -> Vec<SocketAddress> {
        let ips = match host.parse<IpAddress>() {
            Ok(ip) => vec[ip]
            Err(_) => match self.cached(host) {
                Some(ips) => ips
                None => {
                    let ips = net.lookup(host).await?
                    self.store(host, &ips)
                    ips
                }
            }
        }
        socketAddresses(ips, port)
    }

    /// Blocking `resolve`.
    internal func resolveBlocking(&self, host: &string, port: uint16) raises Error -> Vec<SocketAddress> {
        let ips = match host.parse<IpAddress>() {
            Ok(ip) => vec[ip]
            Err(_) => match self.cached(host) {
                Some(ips) => ips
                None => {
                    let ips = net.lookupBlocking(host)?
                    self.store(host, &ips)
                    ips
                }
            }
        }
        socketAddresses(ips, port)
    }
}

func socketAddresses(ips: Vec<IpAddress>, port: uint16) -> Vec<SocketAddress> {
    var out = Vec.withCapacity(ips.len())
    for ip in ips {
        out.push(SocketAddress.new(ip, port))
    }
    out
}

// ----------------------------------------------------------------------
// Connection pool
// ----------------------------------------------------------------------

struct IdleConn {
    conn: PooledConn
    since: Instant
}

/// Idle keep-alive connections, by scheme, host, port and how they're used.
/// The most recently used is handed out first.
internal struct Pool {
    idle: Mutex<HashMap<string, Vec<IdleConn>>>
    internal maxIdlePerHost: uint
    internal idleTimeout: Duration
}

implement Pool {
    internal func new(maxIdlePerHost: uint, idleTimeout: Duration) -> Pool {
        Pool { idle: Mutex.new(HashMap.new()), maxIdlePerHost, idleTimeout }
    }

    /// An idle connection for `key` that still looks usable, if any.
    internal func take(&self, key: &string) -> Option<PooledConn> {
        loop {
            let candidate = {
                var idle = self.idle.lock()
                let Some(list) = idle.getMut(key) else { return None }
                // Drop the ones that sat too long (oldest first).
                while !list.isEmpty() && list[0].since.elapsed() >= self.idleTimeout {
                    let _ = list.remove(0)
                }
                list.pop()
            }
            let Some(ic) = candidate else { return None }
            if ic.conn.conn.looksAlive() {
                return Some(ic.conn)
            }
        }
    }

    /// Keeps `conn` for reuse under `key`.
    internal func put(&self, key: string, conn: PooledConn) {
        if self.maxIdlePerHost == 0 {
            return
        }
        var idle = self.idle.lock()
        if idle.len() > 256 && !idle.containsKey(&key) {
            // Many hosts: forget the ones with nothing idle.
            var empty: Vec<string> = Vec.new()
            for (k, v) in idle.iter() {
                if v.isEmpty() {
                    empty.push(k.clone())
                }
            }
            for k in empty.iter() {
                let _ = idle.remove(k)
            }
        }
        let list = idle.entry(key).orInsertWith(func() -> Vec<IdleConn> { Vec.new() })
        if list.len() >= self.maxIdlePerHost {
            let _ = list.remove(0)
        }
        list.push(IdleConn { conn, since: Instant.now() })
    }

    /// Closes every idle connection.
    internal func clear(&self) {
        self.idle.lock().clear()
    }
}

/// The pool key for `url`. Async connections are shared by the runtime's
/// worker threads; elsewhere (`task.runLocal`, other threads) they stay on
/// the thread that opened them, since their socket belongs to its reactor.
internal func poolKey(url: &Url, blocking: bool) -> string {
    if blocking {
        return format("b|{}|{}|{}", url.scheme(), url.host(), url.effectivePort())
    }
    let current = thread.current()
    let shared = match current.name() {
        Some(n) => n == "task-worker"
        None => false
    }
    if shared {
        format("a|{}|{}|{}", url.scheme(), url.host(), url.effectivePort())
    } else {
        format("t{:?}|{}|{}|{}", current.id(), url.scheme(), url.host(), url.effectivePort())
    }
}

/// TCP keep-alive for pooled connections, so a path that silently drops
/// idle connections is noticed.
internal func pooledKeepAlive() -> KeepAlive {
    KeepAlive.new().withIdle(Duration.fromSecs(30)).withInterval(Duration.fromSecs(10))
}
