// Streaming HTTP/1.1 responses (`StreamingResponse` and
// `BlockingStreamingResponse`) whose bodies implement `io.Reader` and
// `io.BlockingReader` with constant memory, regardless of body size.

package http

import { Reader, Writer, BlockingReader, BlockingWriter } from "io"
import "io"
import { Bytes, ByteBuffer } from "bytes"
import { fromUtf8 } from "str"
import { replace } from "mem"
import { Debug, Formatter, Error as FmtError } from "fmt"

/// Erased async byte stream backing `StreamingResponse`.
internal trait AsyncBodySource: Reader + Send {}

implement<T: Reader + Send> AsyncBodySource for T {}

/// Erased blocking byte stream backing `BlockingStreamingResponse`.
internal trait BlockingBodySource: BlockingReader + Send {}

implement<T: BlockingReader + Send> BlockingBodySource for T {}

/// Where a streaming response's body comes from.
enum AsyncSource {
    /// Any stream, from `sendStreamingOver`.
    Any(Box<dyn AsyncBodySource + Send>)
    /// A `Client` connection, which may go back to its pool.
    Pooled(Conn)
    /// The connection went back to the pool after the body ended.
    Released
}

implement Reader for AsyncSource {
    async func read(&mut self, buf: &mut [uint8]) raises io.Error -> uint {
        match self {
            AsyncSource.Any(s) => s.read(buf).await?
            AsyncSource.Pooled(c) => c.read(buf).await?
            AsyncSource.Released => 0
        }
    }

    async func readBuf(&mut self, buf: &mut ByteBuffer) raises io.Error -> uint {
        match self {
            AsyncSource.Any(s) => s.readBuf(buf).await?
            AsyncSource.Pooled(c) => c.readBuf(buf).await?
            AsyncSource.Released => 0
        }
    }
}

/// Blocking `AsyncSource`.
enum BlockingSource {
    Any(Box<dyn BlockingBodySource + Send>)
    Pooled(Conn)
    Released
}

implement BlockingReader for BlockingSource {
    func readBlocking(&mut self, buf: &mut [uint8]) raises io.Error -> uint {
        match self {
            BlockingSource.Any(s) => s.readBlocking(buf)?
            BlockingSource.Pooled(c) => c.readBlocking(buf)?
            BlockingSource.Released => 0
        }
    }
}

/// Framing state shared by async and blocking streaming response bodies.
enum StreamBodyState {
    Empty
    Fixed(uint64)
    Chunked(ChunkDecoder)
    UntilEof
}

implement StreamBodyState {
    func fromMode(mode: BodyMode) -> StreamBodyState {
        match mode {
            BodyMode.Empty => StreamBodyState.Empty
            BodyMode.Fixed(n) => StreamBodyState.Fixed(n)
            BodyMode.Chunked => StreamBodyState.Chunked(ChunkDecoder.new(uint64.MAX))
            BodyMode.UntilEof => StreamBodyState.UntilEof
        }
    }

    /// Whether the whole body has been handed out.
    func isFinished(&self) -> bool {
        match self {
            StreamBodyState.Empty => true
            StreamBodyState.Fixed(rem) => *rem == 0
            StreamBodyState.Chunked(d) => d.isDone()
            StreamBodyState.UntilEof => false
        }
    }

    /// How many body bytes remain, if known.
    func remaining(&self) -> Option<uint64> {
        match self {
            StreamBodyState.Empty => Some(0)
            StreamBodyState.Fixed(rem) => Some(*rem)
            _ => None
        }
    }
}

func chunkError(e: Error) -> io.Error {
    io.Error.new(io.ErrorKind.InvalidData, e.message())
}

func eofError(chunked: bool) -> io.Error {
    if chunked {
        io.Error.fromStatic(io.ErrorKind.UnexpectedEof, "unexpected EOF in chunked HTTP response body")
    } else {
        io.Error.fromStatic(io.ErrorKind.UnexpectedEof, "unexpected EOF while reading HTTP response body")
    }
}

/// Copies what fits of `src` into `dst` and drops it from `src`.
func drainInto(src: &mut ByteBuffer, dst: &mut [uint8], limit: uint) -> uint {
    var take = if src.len() < dst.len() { src.len() } else { dst.len() }
    if take > limit {
        take = limit
    }
    dst[..take].copyFromSlice(&src.asSlice()[..take])
    src.advance(take)
    take
}

/// A buffer for a body of `n` more bytes, if known, failing if that is
/// over `maxBodyBytes`. Past the default limit it starts smaller and grows,
/// so a false length can't claim much memory before the data arrives.
func bodyBuffer(n: Option<uint64>, maxBodyBytes: uint64) raises Error -> GrowBuf {
    match n {
        Some(len) => {
            if len > maxBodyBytes {
                raise Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size")
            }
            let cap = if len > DEFAULT_MAX_BODY_BYTES { DEFAULT_MAX_BODY_BYTES } else { len }
            GrowBuf.withCapacity(cap as uint)
        }
        None => GrowBuf.new()
    }
}

/// An HTTP/1.1 response whose body is streamed incrementally via `io.Reader`
/// instead of being buffered whole in memory.
public struct StreamingResponse {
    status: StatusCode
    version: Version
    headers: HeaderMap
    source: AsyncSource
    rawBuf: ByteBuffer
    state: StreamBodyState
    lease: Option<Lease>
}

implement StreamingResponse {
    internal func fromParts<S: Reader + Send + static>(
        head: ResponseHead,
        source: S,
        rawBuf: ByteBuffer,
    ) -> StreamingResponse {
        let state = StreamBodyState.fromMode(head.bodyMode)
        StreamingResponse {
            status: head.status,
            version: head.version,
            headers: head.headers,
            source: AsyncSource.Any(Box.new(source)),
            rawBuf,
            state,
            lease: None,
        }
    }

    /// A response on a `Client` connection, returned to the pool through
    /// `lease` once its body has been read.
    internal func fromConn(head: ResponseHead, conn: Conn, rawBuf: ByteBuffer, lease: Option<Lease>) -> StreamingResponse {
        let state = StreamBodyState.fromMode(head.bodyMode)
        var res = StreamingResponse {
            status: head.status,
            version: head.version,
            headers: head.headers,
            source: AsyncSource.Pooled(conn),
            rawBuf,
            state,
            lease,
        }
        res.releaseIfDone()
        res
    }

    /// Returns the connection to its pool once the body is over, if the
    /// server sent nothing past it.
    func releaseIfDone(&mut self) {
        if self.lease.isNone() || !self.state.isFinished() {
            return
        }
        let Some(lease) = self.lease.take() else { return }
        if !self.rawBuf.isEmpty() {
            return
        }
        match replace(&mut self.source, AsyncSource.Released) {
            AsyncSource.Pooled(conn) => lease.release(conn, replace(&mut self.rawBuf, ByteBuffer.new()))
            other => self.source = other
        }
    }

    public func status(&self) -> StatusCode { self.status }
    public func version(&self) -> Version { self.version }
    public func headers(&self) -> &HeaderMap { &self.headers }
    public func header(&self, name: &string) -> Option<&string> { self.headers.get(name) }

    /// Value of `Content-Length` if present and valid.
    public func contentLength(&self) -> Option<uint64> {
        match self.headers.get("content-length") {
            Some(v) => parseUint64Decimal(v.trim())
            None => None
        }
    }

    /// Parsed `Content-Range` header if present and valid.
    public func contentRange(&self) -> Option<ContentRange> {
        match self.headers.get("content-range") {
            Some(v) => ContentRange.parse(v)
            None => None
        }
    }

    /// Buffers the remaining body into a regular `Response`, failing with
    /// `ErrorKind.BodyTooLarge` if the body exceeds `maxBodyBytes`.
    public async func intoResponse(var self, maxBodyBytes: uint64) raises Error -> Response {
        var out = bodyBuffer(self.state.remaining(), maxBodyBytes)?
        loop {
            let n = self.read(out.spare(uint.MAX)).await?
            if n == 0 {
                break
            }
            out.filled(n)
            if (out.len() as uint64) > maxBodyBytes {
                raise Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size")
            }
        }
        Response {
            status: self.status,
            version: self.version,
            headers: self.headers,
            body: out.freeze(),
            upgrade: None,
        }
    }

    /// Buffers the remaining body into `Bytes`, up to `maxBodyBytes`.
    public async func bytes(self, maxBodyBytes: uint64) raises Error -> Bytes {
        self.intoResponse(maxBodyBytes).await?.intoBody()
    }

    /// Buffers the remaining body as UTF-8 text, up to `maxBodyBytes`.
    public async func text(self, maxBodyBytes: uint64) raises Error -> string {
        let body = self.bytes(maxBodyBytes).await?
        try {
            String.from(fromUtf8(body.asSlice())?)
        } except {
            raise Error.new(ErrorKind.InvalidUtf8, "response body is not valid UTF-8")
        }
    }
}

implement Reader for StreamingResponse {
    async func read(&mut self, buf: &mut [uint8]) raises io.Error -> uint {
        if buf.isEmpty() {
            return 0
        }
        let n = match &mut self.state {
            StreamBodyState.Empty => 0
            StreamBodyState.Fixed(rem) => {
                if *rem == 0 {
                    return 0
                }
                let cap = if (buf.len() as uint64) < *rem { buf.len() } else { *rem as uint }
                let n = if !self.rawBuf.isEmpty() {
                    drainInto(&mut self.rawBuf, buf, cap)
                } else {
                    let n = self.source.read(&mut buf[..cap]).await?
                    if n == 0 {
                        raise eofError(false)
                    }
                    n
                }
                *rem -= n as uint64
                n
            }
            StreamBodyState.Chunked(decoder) => {
                loop {
                    let step = try { decoder.frame(&mut self.rawBuf)? } except e { raise chunkError(e) }
                    match step {
                        ChunkStep.Done => break 0
                        ChunkStep.Data(rem) => {
                            let n = if !self.rawBuf.isEmpty() {
                                drainInto(&mut self.rawBuf, buf, rem)
                            } else {
                                // Read the chunk's data straight into `buf`.
                                let cap = if buf.len() < rem { buf.len() } else { rem }
                                let n = self.source.read(&mut buf[..cap]).await?
                                if n == 0 {
                                    raise eofError(true)
                                }
                                n
                            }
                            decoder.took(n)
                            break n
                        }
                        ChunkStep.NeedMore => {
                            if self.source.readBuf(&mut self.rawBuf).await? == 0 {
                                raise eofError(true)
                            }
                        }
                    }
                }
            }
            StreamBodyState.UntilEof => {
                if !self.rawBuf.isEmpty() {
                    drainInto(&mut self.rawBuf, buf, uint.MAX)
                } else {
                    self.source.read(buf).await?
                }
            }
        }
        self.releaseIfDone()
        n
    }
}

implement Debug for StreamingResponse {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.debugStruct("StreamingResponse")
            .field("status", &self.status)
            .field("version", &self.version)
            .field("headers", &self.headers)
            .finish()?
    }
}

/// Blocking counterpart to `StreamingResponse`, implementing `io.BlockingReader`.
public struct BlockingStreamingResponse {
    status: StatusCode
    version: Version
    headers: HeaderMap
    source: BlockingSource
    rawBuf: ByteBuffer
    state: StreamBodyState
    lease: Option<Lease>
}

implement BlockingStreamingResponse {
    internal func fromParts<S: BlockingReader + Send + static>(
        head: ResponseHead,
        source: S,
        rawBuf: ByteBuffer,
    ) -> BlockingStreamingResponse {
        let state = StreamBodyState.fromMode(head.bodyMode)
        BlockingStreamingResponse {
            status: head.status,
            version: head.version,
            headers: head.headers,
            source: BlockingSource.Any(Box.new(source)),
            rawBuf,
            state,
            lease: None,
        }
    }

    internal func fromConn(head: ResponseHead, conn: Conn, rawBuf: ByteBuffer, lease: Option<Lease>) -> BlockingStreamingResponse {
        let state = StreamBodyState.fromMode(head.bodyMode)
        var res = BlockingStreamingResponse {
            status: head.status,
            version: head.version,
            headers: head.headers,
            source: BlockingSource.Pooled(conn),
            rawBuf,
            state,
            lease,
        }
        res.releaseIfDone()
        res
    }

    func releaseIfDone(&mut self) {
        if self.lease.isNone() || !self.state.isFinished() {
            return
        }
        let Some(lease) = self.lease.take() else { return }
        if !self.rawBuf.isEmpty() {
            return
        }
        match replace(&mut self.source, BlockingSource.Released) {
            BlockingSource.Pooled(conn) => lease.release(conn, replace(&mut self.rawBuf, ByteBuffer.new()))
            other => self.source = other
        }
    }

    public func status(&self) -> StatusCode { self.status }
    public func version(&self) -> Version { self.version }
    public func headers(&self) -> &HeaderMap { &self.headers }
    public func header(&self, name: &string) -> Option<&string> { self.headers.get(name) }

    /// Value of `Content-Length` if present and valid.
    public func contentLength(&self) -> Option<uint64> {
        match self.headers.get("content-length") {
            Some(v) => parseUint64Decimal(v.trim())
            None => None
        }
    }

    /// Parsed `Content-Range` header if present and valid.
    public func contentRange(&self) -> Option<ContentRange> {
        match self.headers.get("content-range") {
            Some(v) => ContentRange.parse(v)
            None => None
        }
    }

    /// Buffers the remaining body into a regular `Response`, failing with
    /// `ErrorKind.BodyTooLarge` if the body exceeds `maxBodyBytes`.
    public func intoResponseBlocking(var self, maxBodyBytes: uint64) raises Error -> Response {
        var out = bodyBuffer(self.state.remaining(), maxBodyBytes)?
        loop {
            let n = self.readBlocking(out.spare(uint.MAX))?
            if n == 0 {
                break
            }
            out.filled(n)
            if (out.len() as uint64) > maxBodyBytes {
                raise Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size")
            }
        }
        Response {
            status: self.status,
            version: self.version,
            headers: self.headers,
            body: out.freeze(),
            upgrade: None,
        }
    }
}

implement BlockingReader for BlockingStreamingResponse {
    func readBlocking(&mut self, buf: &mut [uint8]) raises io.Error -> uint {
        if buf.isEmpty() {
            return 0
        }
        let n = match &mut self.state {
            StreamBodyState.Empty => 0
            StreamBodyState.Fixed(rem) => {
                if *rem == 0 {
                    return 0
                }
                let cap = if (buf.len() as uint64) < *rem { buf.len() } else { *rem as uint }
                let n = if !self.rawBuf.isEmpty() {
                    drainInto(&mut self.rawBuf, buf, cap)
                } else {
                    let n = self.source.readBlocking(&mut buf[..cap])?
                    if n == 0 {
                        raise eofError(false)
                    }
                    n
                }
                *rem -= n as uint64
                n
            }
            StreamBodyState.Chunked(decoder) => {
                loop {
                    let step = try { decoder.frame(&mut self.rawBuf)? } except e { raise chunkError(e) }
                    match step {
                        ChunkStep.Done => break 0
                        ChunkStep.Data(rem) => {
                            let n = if !self.rawBuf.isEmpty() {
                                drainInto(&mut self.rawBuf, buf, rem)
                            } else {
                                let cap = if buf.len() < rem { buf.len() } else { rem }
                                let n = self.source.readBlocking(&mut buf[..cap])?
                                if n == 0 {
                                    raise eofError(true)
                                }
                                n
                            }
                            decoder.took(n)
                            break n
                        }
                        ChunkStep.NeedMore => {
                            if readSpareBlocking(&mut self.source, &mut self.rawBuf, uint.MAX, 16384)? == 0 {
                                raise eofError(true)
                            }
                        }
                    }
                }
            }
            StreamBodyState.UntilEof => {
                if !self.rawBuf.isEmpty() {
                    drainInto(&mut self.rawBuf, buf, uint.MAX)
                } else {
                    self.source.readBlocking(buf)?
                }
            }
        }
        self.releaseIfDone()
        n
    }
}

implement Debug for BlockingStreamingResponse {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.debugStruct("BlockingStreamingResponse")
            .field("status", &self.status)
            .field("version", &self.version)
            .field("headers", &self.headers)
            .finish()?
    }
}

/// Sends `req` over an async `Reader + Writer` and returns a `StreamingResponse`
/// as soon as the response headers arrive, without buffering the body.
public async func sendStreamingOver<S: Reader + Writer + Send + static>(
    var stream: S,
    req: &Request,
) raises Error -> StreamingResponse {
    var wbuf = ByteBuffer.new()
    writeRequest(&mut stream, &mut wbuf, req, false).await?
    var readBuf = ByteBuffer.new()
    var received = false
    let head = readHead(&mut stream, &mut readBuf, req.method == Method.Head, &mut received).await?.head
    StreamingResponse.fromParts(head, stream, readBuf)
}

/// Blocking counterpart to `sendStreamingOver`.
public func sendStreamingOverBlocking<S: BlockingReader + BlockingWriter + Send + static>(
    var stream: S,
    req: &Request,
) raises Error -> BlockingStreamingResponse {
    var wbuf = ByteBuffer.new()
    writeRequestBlocking(&mut stream, &mut wbuf, req, false)?
    var readBuf = ByteBuffer.new()
    var received = false
    let head = readHeadBlocking(&mut stream, &mut readBuf, req.method == Method.Head, &mut received)?.head
    BlockingStreamingResponse.fromParts(head, stream, readBuf)
}
