//! Sans-I/O HTTP/1.1 wire parser, chunked decoder/encoder, and serializer
//! (RFC 9112). Zero I/O: takes bytes in, produces structured heads/bodies or
//! encoded buffers out, driving both async and blocking transports.

package http

import { fromUtf8 } from "str"
import { Bytes, ByteBuffer } from "bytes"

/// Maximum accepted header block size (64 KiB).
public const MAX_HEADER_BYTES: uint = 64 * 1024

/// Default maximum message body size (16 MiB).
public const DEFAULT_MAX_BODY_BYTES: uint64 = 16 * 1024 * 1024

/// How an HTTP/1.1 message body is framed on the wire.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum BodyMode {
    Empty
    Fixed(uint64)
    Chunked
    UntilEof
}

/// Parsed HTTP/1.1 request head (request line + headers).
@derive(Clone, Debug)
public struct RequestHead {
    public method: Method
    public target: string
    public version: Version
    public headers: HeaderMap
    public bodyMode: BodyMode
}

/// Parsed HTTP/1.1 response head (status line + headers).
@derive(Clone, Debug)
public struct ResponseHead {
    public version: Version
    public status: StatusCode
    public headers: HeaderMap
    public bodyMode: BodyMode
}

/// Finds the first index of `\r\n` in `buf` starting at `from`.
func findCrlf(buf: &[uint8], from: uint) -> Option<uint> {
    if buf.len() < from + 2 {
        return None
    }
    var i = from
    let limit = buf.len() - 1
    while i < limit {
        if buf[i] == 13 && buf[i + 1] == 10 {
            return Some(i)
        }
        i += 1
    }
    None
}

/// Finds the end of the HTTP header block (`\r\n\r\n`), returning the byte
/// index right after the terminating `\r\n\r\n`.
func findHeaderEnd(buf: &[uint8]) -> Option<uint> {
    if buf.len() < 4 {
        return None
    }
    var i: uint = 0
    let limit = buf.len() - 3
    while i < limit {
        if buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10 {
            return Some(i + 4)
        }
        i += 1
    }
    None
}

func parseHeaders(buf: &[uint8], start: uint, end: uint) -> HttpResult<HeaderMap> {
    var headers = HeaderMap.new()
    var pos = start
    while pos < end {
        let Some(eol) = findCrlf(buf, pos) else {
            return Err(Error.new(ErrorKind.InvalidHeader, "unterminated header line"))
        }
        if eol == pos {
            break
        }
        let lineBytes = &buf[pos..eol]
        let line = match fromUtf8(lineBytes) {
            Ok(s) => s
            Err(_) => return Err(Error.new(ErrorKind.InvalidHeader, "header line is not valid UTF-8"))
        }
        let Some(colon) = line.find(":") else {
            return Err(Error.fromString(ErrorKind.InvalidHeader, format("missing `:` in header `{line}`")))
        }
        let name = line.slice(0, colon)
        if !isValidToken(name) {
            return Err(Error.fromString(ErrorKind.InvalidHeader, format("invalid header name `{name}`")))
        }
        let value = line.slice(colon + 1, line.len()).trim()
        if !isValidHeaderValue(value) {
            return Err(Error.new(ErrorKind.InvalidHeader, "invalid characters in header value"))
        }
        headers.append(name, value)
        pos = eol + 2
    }
    Ok(headers)
}

/// Resolves body framing per RFC 9112 §6.3, rejecting request smuggling
/// combinations (`Transfer-Encoding` + `Content-Length`, or conflicting
/// duplicate `Content-Length` headers).
func determineBodyMode(headers: &HeaderMap, isRequest: bool, status: Option<StatusCode>, requestWasHead: bool) -> HttpResult<BodyMode> {
    if !isRequest {
        if requestWasHead {
            return Ok(BodyMode.Empty)
        }
        if let Some(st) = status {
            if st.isInformational() || st == StatusCode.NO_CONTENT || st == StatusCode.NOT_MODIFIED {
                return Ok(BodyMode.Empty)
            }
        }
    }

    let teValues = headers.getAll("transfer-encoding")
    let clValues = headers.getAll("content-length")

    if !teValues.isEmpty() {
        if !clValues.isEmpty() {
            return Err(Error.new(ErrorKind.InvalidHttp, "message contains both Transfer-Encoding and Content-Length"))
        }
        var hasChunked = false
        var i: uint = 0
        while i < teValues.len() {
            if containsIgnoreAsciiCase(teValues[i], "chunked") {
                hasChunked = true
            }
            i += 1
        }
        if hasChunked {
            return Ok(BodyMode.Chunked)
        }
        if isRequest {
            return Err(Error.new(ErrorKind.InvalidHttp, "unsupported Transfer-Encoding without chunked"))
        }
        return Ok(BodyMode.UntilEof)
    }

    if !clValues.isEmpty() {
        var parsedLen: Option<uint64> = None
        var i: uint = 0
        while i < clValues.len() {
            for part in clValues[i].split(",") {
                let trimmed = part.trim()
                let n = match trimmed.parse<uint64>() {
                    Ok(v) => v
                    Err(_) => return Err(Error.fromString(ErrorKind.InvalidHeader, format("invalid Content-Length `{trimmed}`")))
                }
                match parsedLen {
                    Some(prev) if prev != n => {
                        return Err(Error.new(ErrorKind.InvalidHttp, "conflicting Content-Length headers"))
                    }
                    _ => parsedLen = Some(n)
                }
            }
            i += 1
        }
        let len = parsedLen.unwrapOr(0)
        return Ok(if len == 0 { BodyMode.Empty } else { BodyMode.Fixed(len) })
    }

    if isRequest {
        Ok(BodyMode.Empty)
    } else {
        Ok(BodyMode.UntilEof)
    }
}

/// Attempts to parse an HTTP/1.1 request head from `buf`.
/// Returns `Ok(None)` if more bytes are needed before `\r\n\r\n`.
/// Returns `Ok(Some((head, consumed)))` on success.
public func parseRequestHead(buf: &[uint8]) -> HttpResult<Option<(RequestHead, uint)>> {
    let Some(headerEnd) = findHeaderEnd(buf) else {
        if buf.len() > MAX_HEADER_BYTES {
            return Err(Error.new(ErrorKind.BodyTooLarge, "HTTP request headers exceed maximum size"))
        }
        return Ok(None)
    }
    if headerEnd > MAX_HEADER_BYTES {
        return Err(Error.new(ErrorKind.BodyTooLarge, "HTTP request headers exceed maximum size"))
    }
    let Some(lineEnd) = findCrlf(buf, 0) else {
        return Err(Error.new(ErrorKind.InvalidHttp, "malformed request line"))
    }
    let reqLine = match fromUtf8(&buf[0..lineEnd]) {
        Ok(s) => s
        Err(_) => return Err(Error.new(ErrorKind.InvalidHttp, "request line is not valid UTF-8"))
    }
    let Some(sp1) = reqLine.find(" ") else {
        return Err(Error.fromString(ErrorKind.InvalidHttp, format("invalid request line `{reqLine}`")))
    }
    let methodStr = reqLine.slice(0, sp1)
    let afterMethod = reqLine.slice(sp1 + 1, reqLine.len())
    let Some(sp2) = afterMethod.find(" ") else {
        return Err(Error.fromString(ErrorKind.InvalidHttp, format("invalid request line `{reqLine}`")))
    }
    let target = afterMethod.slice(0, sp2)
    let versionStr = afterMethod.slice(sp2 + 1, afterMethod.len())
    if target.isEmpty() || versionStr.contains(" ") {
        return Err(Error.fromString(ErrorKind.InvalidHttp, format("invalid request line `{reqLine}`")))
    }

    let method = Method.parse(methodStr)?
    let version = Version.parse(versionStr)?
    let headers = parseHeaders(buf, lineEnd + 2, headerEnd - 2)?
    if version == Version.Http11 && !headers.containsKey("host") {
        return Err(Error.new(ErrorKind.InvalidHttp, "HTTP/1.1 request missing Host header"))
    }
    let bodyMode = determineBodyMode(&headers, true, None, false)?
    Ok(Some((
        RequestHead {
            method,
            target: String.from(target),
            version,
            headers,
            bodyMode,
        },
        headerEnd,
    )))
}

/// Attempts to parse an HTTP/1.1 response head from `buf`.
public func parseResponseHead(buf: &[uint8], requestWasHead: bool) -> HttpResult<Option<(ResponseHead, uint)>> {
    let Some(headerEnd) = findHeaderEnd(buf) else {
        if buf.len() > MAX_HEADER_BYTES {
            return Err(Error.new(ErrorKind.BodyTooLarge, "HTTP response headers exceed maximum size"))
        }
        return Ok(None)
    }
    if headerEnd > MAX_HEADER_BYTES {
        return Err(Error.new(ErrorKind.BodyTooLarge, "HTTP response headers exceed maximum size"))
    }
    let Some(lineEnd) = findCrlf(buf, 0) else {
        return Err(Error.new(ErrorKind.InvalidHttp, "malformed status line"))
    }
    let statusLine = match fromUtf8(&buf[0..lineEnd]) {
        Ok(s) => s
        Err(_) => return Err(Error.new(ErrorKind.InvalidHttp, "status line is not valid UTF-8"))
    }
    let Some(sp1) = statusLine.find(" ") else {
        return Err(Error.fromString(ErrorKind.InvalidHttp, format("invalid status line `{statusLine}`")))
    }
    let versionStr = statusLine.slice(0, sp1)
    let rest = statusLine.slice(sp1 + 1, statusLine.len())
    let codeStr = match rest.find(" ") {
        Some(sp2) => rest.slice(0, sp2)
        None => rest
    }
    if codeStr.len() != 3 {
        return Err(Error.fromString(ErrorKind.InvalidStatus, format("invalid HTTP status `{codeStr}`")))
    }
    let code = match codeStr.parse<uint16>() {
        Ok(n) => StatusCode.fromUint16(n)?
        Err(_) => return Err(Error.fromString(ErrorKind.InvalidStatus, format("invalid HTTP status `{codeStr}`")))
    }
    let version = Version.parse(versionStr)?
    let headers = parseHeaders(buf, lineEnd + 2, headerEnd - 2)?
    let bodyMode = determineBodyMode(&headers, false, Some(code), requestWasHead)?
    Ok(Some((
        ResponseHead { version, status: code, headers, bodyMode },
        headerEnd,
    )))
}

/// Whether a connection should stay open after this message (RFC 9112 §9.3).
public func shouldKeepAlive(version: Version, headers: &HeaderMap) -> bool {
    let conns = headers.getAll("connection")
    var i: uint = 0
    var sawKeepAlive = false
    while i < conns.len() {
        if containsIgnoreAsciiCase(conns[i], "close") {
            return false
        }
        if containsIgnoreAsciiCase(conns[i], "keep-alive") {
            sawKeepAlive = true
        }
        i += 1
    }
    match version {
        Version.Http11 => true
        Version.Http10 => sawKeepAlive
    }
}

/// Encodes an HTTP/1.1 request to a `ByteBuffer`.
public func encodeRequest(req: &Request, keepAlive: bool) -> HttpResult<ByteBuffer> {
    var out = ByteBuffer.withCapacity(256 + req.body.len())
    let target = req.url.requestTarget()
    let line = format("{} {target} {}\r\n", req.method, req.version)
    out.extendFromSlice(line.asBytes())

    if !req.headers.containsKey("host") {
        let host = req.url.hostHeader()
        if !host.isEmpty() {
            out.extendFromSlice(format("host: {host}\r\n").asBytes())
        }
    }
    if !req.headers.containsKey("connection") {
        if keepAlive {
            out.extendFromSlice("connection: keep-alive\r\n".asBytes())
        } else {
            out.extendFromSlice("connection: close\r\n".asBytes())
        }
    }
    let hasBody = !req.body.isEmpty()
        || req.method == Method.Post
        || req.method == Method.Put
        || req.method == Method.Patch
    if hasBody && !req.headers.containsKey("content-length") && !req.headers.containsKey("transfer-encoding") {
        out.extendFromSlice(format("content-length: {}\r\n", req.body.len()).asBytes())
    }

    for field in req.headers.entries().iter() {
        if !isValidToken(field.name.asStr()) {
            return Err(Error.fromString(ErrorKind.InvalidHeader, format("invalid header name `{}`", field.name)))
        }
        if !isValidHeaderValue(field.value.asStr()) {
            return Err(Error.fromString(ErrorKind.InvalidHeader, format("invalid header value for `{}`", field.name)))
        }
        out.extendFromSlice(format("{}: {}\r\n", field.name, field.value).asBytes())
    }
    out.extendFromSlice("\r\n".asBytes())
    if !req.body.isEmpty() {
        out.extendFromSlice(req.body.asSlice())
    }
    Ok(out)
}

/// Encodes an HTTP/1.1 response to a `ByteBuffer`.
public func encodeResponse(res: &Response, keepAlive: bool, suppressBody: bool) -> HttpResult<ByteBuffer> {
    var out = ByteBuffer.withCapacity(256 + res.body.len())
    let reason = res.status.canonicalReason()
    let statusLine = if reason.isEmpty() {
        format("{} {}\r\n", res.version, res.status.asUint16())
    } else {
        format("{} {} {reason}\r\n", res.version, res.status.asUint16())
    }
    out.extendFromSlice(statusLine.asBytes())

    let noBodyStatus = res.status.isInformational()
        || res.status == StatusCode.NO_CONTENT
        || res.status == StatusCode.NOT_MODIFIED
    if !noBodyStatus && !res.headers.containsKey("content-length") && !res.headers.containsKey("transfer-encoding") {
        out.extendFromSlice(format("content-length: {}\r\n", res.body.len()).asBytes())
    }
    if !res.headers.containsKey("connection") {
        if keepAlive {
            out.extendFromSlice("connection: keep-alive\r\n".asBytes())
        } else {
            out.extendFromSlice("connection: close\r\n".asBytes())
        }
    }

    for field in res.headers.entries().iter() {
        if !isValidToken(field.name.asStr()) {
            return Err(Error.fromString(ErrorKind.InvalidHeader, format("invalid header name `{}`", field.name)))
        }
        if !isValidHeaderValue(field.value.asStr()) {
            return Err(Error.fromString(ErrorKind.InvalidHeader, format("invalid header value for `{}`", field.name)))
        }
        out.extendFromSlice(format("{}: {}\r\n", field.name, field.value).asBytes())
    }
    out.extendFromSlice("\r\n".asBytes())
    if !suppressBody && !noBodyStatus && !res.body.isEmpty() {
        out.extendFromSlice(res.body.asSlice())
    }
    Ok(out)
}

/// Encodes `chunks` as an HTTP/1.1 chunked transfer-coding stream.
public func encodeChunked(chunks: &[&[uint8]]) -> ByteBuffer {
    var out = ByteBuffer.new()
    var i: uint = 0
    while i < chunks.len() {
        let c = chunks[i]
        if c.len() > 0 {
            out.extendFromSlice(format("{:x}\r\n", c.len()).asBytes())
            out.extendFromSlice(c)
            out.extendFromSlice("\r\n".asBytes())
        }
        i += 1
    }
    out.extendFromSlice("0\r\n\r\n".asBytes())
    out
}

enum ChunkState {
    SizeLine
    Data(uint)
    DataCrlf
    Trailers
    Done
}

/// Incremental sans-I/O decoder for HTTP/1.1 `Transfer-Encoding: chunked`.
public struct ChunkDecoder {
    state: ChunkState
    decoded: uint64
    maxBytes: uint64
}

implement ChunkDecoder {
    public func new(maxBytes: uint64) -> ChunkDecoder {
        ChunkDecoder { state: ChunkState.SizeLine, decoded: 0, maxBytes }
    }

    /// Consumes available chunked bytes from `input`, appending decoded payload
    /// bytes into `output`. Returns `Ok(true)` once the terminating `0\r\n`
    /// and trailers have been fully consumed, or `Ok(false)` when more input
    /// bytes are needed.
    public func decode(&mut self, input: &mut ByteBuffer, output: &mut ByteBuffer) -> HttpResult<bool> {
        loop {
            match self.state {
                ChunkState.SizeLine => {
                    let Some(eol) = findCrlf(input.asSlice(), 0) else {
                        if input.len() > 4096 {
                            return Err(Error.new(ErrorKind.InvalidHttp, "chunk size line too long"))
                        }
                        return Ok(false)
                    }
                    let line = match fromUtf8(&input.asSlice()[0..eol]) {
                        Ok(s) => s
                        Err(_) => return Err(Error.new(ErrorKind.InvalidHttp, "chunk size line is not valid UTF-8"))
                    }
                    let hexPart = match line.find(";") {
                        Some(semi) => line.slice(0, semi).trim()
                        None => line.trim()
                    }
                    let size = match uint64.fromStrRadix(hexPart, 16) {
                        Ok(n) => n
                        Err(_) => return Err(Error.fromString(ErrorKind.InvalidHttp, format("invalid chunk size `{hexPart}`")))
                    }
                    input.advance(eol + 2)
                    if size == 0 {
                        self.state = ChunkState.Trailers
                    } else {
                        if self.decoded + size > self.maxBytes {
                            return Err(Error.new(ErrorKind.BodyTooLarge, "chunked body exceeds maximum size"))
                        }
                        self.decoded += size
                        self.state = ChunkState.Data(size as uint)
                    }
                }
                ChunkState.Data(rem) => {
                    if input.isEmpty() {
                        return Ok(false)
                    }
                    let take = if input.len() < rem { input.len() } else { rem }
                    output.extendFromSlice(&input.asSlice()[0..take])
                    input.advance(take)
                    if take == rem {
                        self.state = ChunkState.DataCrlf
                    } else {
                        self.state = ChunkState.Data(rem - take)
                        return Ok(false)
                    }
                }
                ChunkState.DataCrlf => {
                    if input.len() < 2 {
                        return Ok(false)
                    }
                    if input[0] != 13 || input[1] != 10 {
                        return Err(Error.new(ErrorKind.InvalidHttp, "expected CRLF after chunk data"))
                    }
                    input.advance(2)
                    self.state = ChunkState.SizeLine
                }
                ChunkState.Trailers => {
                    let Some(eol) = findCrlf(input.asSlice(), 0) else {
                        return Ok(false)
                    }
                    input.advance(eol + 2)
                    if eol == 0 {
                        self.state = ChunkState.Done
                        return Ok(true)
                    }
                }
                ChunkState.Done => return Ok(true)
            }
        }
    }
}
