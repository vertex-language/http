// Streaming HTTP/1.1 responses (`StreamingResponse` and
// `BlockingStreamingResponse`) whose bodies implement `io.Reader` and
// `io.BlockingReader` with constant memory, regardless of body size.

package http

import { Reader, Writer, BlockingReader, BlockingWriter } from "io"
import "io"
import { Bytes, ByteBuffer } from "bytes"
import { fromUtf8 } from "str"
import { Debug, Formatter, Error as FmtError } from "fmt"

/// Erased async byte stream backing `StreamingResponse`.
internal trait AsyncBodySource: Reader + Send {}

implement<T: Reader + Send> AsyncBodySource for T {}

/// Erased blocking byte stream backing `BlockingStreamingResponse`.
internal trait BlockingBodySource: BlockingReader + Send {}

implement<T: BlockingReader + Send> BlockingBodySource for T {}

/// Framing state shared by async and blocking streaming response bodies.
enum StreamBodyState {
    Empty
    Fixed(uint64)
    Chunked(ChunkDecoder, ByteBuffer, bool)
    UntilEof
}

implement StreamBodyState {
    func fromMode(mode: BodyMode) -> StreamBodyState {
        match mode {
            BodyMode.Empty => StreamBodyState.Empty
            BodyMode.Fixed(n) => StreamBodyState.Fixed(n)
            BodyMode.Chunked => StreamBodyState.Chunked(ChunkDecoder.new(uint64.MAX), ByteBuffer.new(), false)
            BodyMode.UntilEof => StreamBodyState.UntilEof
        }
    }
}

/// An HTTP/1.1 response whose body is streamed incrementally via `io.Reader`
/// instead of being buffered whole in memory.
public struct StreamingResponse {
    status: StatusCode
    version: Version
    headers: HeaderMap
    source: Box<dyn AsyncBodySource + Send>
    rawBuf: ByteBuffer
    state: StreamBodyState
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
            source: Box.new(source),
            rawBuf,
            state,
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
        var out = ByteBuffer.new()
        var chunk: Vec<uint8> = vec[0 as uint8; 16384]
        loop {
            let n = self.read(chunk.asMutSlice()).await?
            if n == 0 {
                break
            }
            if (out.len() as uint64) + (n as uint64) > maxBodyBytes {
                raise Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size")
            }
            out.extendFromSlice(&chunk.asSlice()[..n])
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
        match &mut self.state {
            StreamBodyState.Empty => 0
            StreamBodyState.Fixed(rem) => {
                if *rem == 0 {
                    return 0
                }
                let cap = if (buf.len() as uint64) < *rem { buf.len() } else { *rem as uint }
                if !self.rawBuf.isEmpty() {
                    let take = if self.rawBuf.len() < cap { self.rawBuf.len() } else { cap }
                    buf[..take].copyFromSlice(&self.rawBuf.asSlice()[..take])
                    self.rawBuf.advance(take)
                    *rem -= take as uint64
                    return take
                }
                let n = self.source.read(&mut buf[..cap]).await?
                if n == 0 {
                    raise io.Error.fromStatic(
                        io.ErrorKind.UnexpectedEof,
                        "unexpected EOF while reading HTTP response body",
                    )
                }
                *rem -= n as uint64
                n
            }
            StreamBodyState.Chunked(decoder, decoded, done) => {
                loop {
                    if !decoded.isEmpty() {
                        let take = if decoded.len() < buf.len() { decoded.len() } else { buf.len() }
                        buf[..take].copyFromSlice(&decoded.asSlice()[..take])
                        decoded.advance(take)
                        return take
                    }
                    if *done {
                        return 0
                    }
                    *done = try { decoder.decode(&mut self.rawBuf, decoded)? } except e {
                        raise io.Error.new(io.ErrorKind.InvalidData, e.message())
                    }
                    if !decoded.isEmpty() {
                        continue
                    }
                    if *done {
                        return 0
                    }
                    let n = self.source.readBuf(&mut self.rawBuf).await?
                    if n == 0 {
                        raise io.Error.fromStatic(
                            io.ErrorKind.UnexpectedEof,
                            "unexpected EOF in chunked HTTP response body",
                        )
                    }
                }
            }
            StreamBodyState.UntilEof => {
                if !self.rawBuf.isEmpty() {
                    let take = if self.rawBuf.len() < buf.len() { self.rawBuf.len() } else { buf.len() }
                    buf[..take].copyFromSlice(&self.rawBuf.asSlice()[..take])
                    self.rawBuf.advance(take)
                    return take
                }
                self.source.read(buf).await?
            }
        }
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
    source: Box<dyn BlockingBodySource + Send>
    rawBuf: ByteBuffer
    state: StreamBodyState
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
            source: Box.new(source),
            rawBuf,
            state,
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
        var out = ByteBuffer.new()
        var chunk: [uint8; 16384] = [0; 16384]
        loop {
            let n = self.readBlocking(&mut chunk)?
            if n == 0 {
                break
            }
            if (out.len() as uint64) + (n as uint64) > maxBodyBytes {
                raise Error.new(ErrorKind.BodyTooLarge, "HTTP body exceeds maximum size")
            }
            out.extendFromSlice(&chunk[..n])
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
        match &mut self.state {
            StreamBodyState.Empty => 0
            StreamBodyState.Fixed(rem) => {
                if *rem == 0 {
                    return 0
                }
                let cap = if (buf.len() as uint64) < *rem { buf.len() } else { *rem as uint }
                if !self.rawBuf.isEmpty() {
                    let take = if self.rawBuf.len() < cap { self.rawBuf.len() } else { cap }
                    buf[..take].copyFromSlice(&self.rawBuf.asSlice()[..take])
                    self.rawBuf.advance(take)
                    *rem -= take as uint64
                    return take
                }
                let n = self.source.readBlocking(&mut buf[..cap])?
                if n == 0 {
                    raise io.Error.fromStatic(
                        io.ErrorKind.UnexpectedEof,
                        "unexpected EOF while reading HTTP response body",
                    )
                }
                *rem -= n as uint64
                n
            }
            StreamBodyState.Chunked(decoder, decoded, done) => {
                var tmp: [uint8; 8192] = [0; 8192]
                loop {
                    if !decoded.isEmpty() {
                        let take = if decoded.len() < buf.len() { decoded.len() } else { buf.len() }
                        buf[..take].copyFromSlice(&decoded.asSlice()[..take])
                        decoded.advance(take)
                        return take
                    }
                    if *done {
                        return 0
                    }
                    *done = try { decoder.decode(&mut self.rawBuf, decoded)? } except e {
                        raise io.Error.new(io.ErrorKind.InvalidData, e.message())
                    }
                    if !decoded.isEmpty() {
                        continue
                    }
                    if *done {
                        return 0
                    }
                    let n = self.source.readBlocking(&mut tmp)?
                    if n == 0 {
                        raise io.Error.fromStatic(
                            io.ErrorKind.UnexpectedEof,
                            "unexpected EOF in chunked HTTP response body",
                        )
                    }
                    self.rawBuf.extendFromSlice(&tmp[..n])
                }
            }
            StreamBodyState.UntilEof => {
                if !self.rawBuf.isEmpty() {
                    let take = if self.rawBuf.len() < buf.len() { self.rawBuf.len() } else { buf.len() }
                    buf[..take].copyFromSlice(&self.rawBuf.asSlice()[..take])
                    self.rawBuf.advance(take)
                    return take
                }
                self.source.readBlocking(buf)?
            }
        }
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
    let encoded = encodeRequest(req, false)?
    stream.writeAll(encoded.asSlice()).await?
    stream.flush().await?

    let isHead = req.method == Method.Head
    var readBuf = ByteBuffer.new()
    let head = loop {
        if let Some((h, consumed)) = parseResponseHead(readBuf.asSlice(), isHead)? {
            readBuf.advance(consumed)
            break h
        }
        let n = stream.readBuf(&mut readBuf).await?
        if n == 0 {
            raise Error.new(ErrorKind.ConnectionClosed, "connection closed before response headers")
        }
    }
    StreamingResponse.fromParts(head, stream, readBuf)
}

/// Blocking counterpart to `sendStreamingOver`.
public func sendStreamingOverBlocking<S: BlockingReader + BlockingWriter + Send + static>(
    var stream: S,
    req: &Request,
) raises Error -> BlockingStreamingResponse {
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
            raise Error.new(ErrorKind.ConnectionClosed, "connection closed before response headers")
        }
        readBuf.extendFromSlice(&chunk[..n])
    }
    BlockingStreamingResponse.fromParts(head, stream, readBuf)
}
