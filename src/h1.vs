// Sans-I/O HTTP/1.1 wire parser, chunked decoder/encoder, and serializer
// (RFC 9112). Zero I/O: takes bytes in, produces structured heads/bodies or
// encoded buffers out, driving both async and blocking transports.

package http

import { fromUtf8, fromUtf8Unchecked } from "str"
import { Bytes, ByteBuffer } from "bytes"

unsafe extern "C" {
    func memchr(s: *const uint8, c: c_int, n: uint) -> *const uint8
}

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

/// Zero-copy parsed server request head (owning its `rawHead: Bytes` inside
/// `headers` and pre-computing `url`, `bodyMode`, and `keepAlive` in a single
/// pass).
internal struct ParsedServerRequest {
    internal method: Method
    internal url: Url
    internal version: Version
    internal headers: HeaderMap
    internal bodyMode: BodyMode
    internal keepAlive: bool
}

/// Finds the next `'\n'` (0x0A) at or after `pos` using 64-bit SWAR for short
/// slices (avoiding libc PLT call overhead on small header lines) and libc
/// `memchr` (NEON / AVX2) for longer slices.
func findLfFast(buf: &[uint8], pos: uint) -> Option<uint> {
    let len = buf.len()
    let rem = len - pos
    let base = buf.asPtr()
    if rem > 64 {
        let found = unsafe { memchr(base.add(pos), 10, rem) }
        if found.isNull() {
            return None
        }
        return Some((found as uint) - (base as uint))
    }
    var i = pos
    while i + 8 <= len {
        let w = unsafe { loadU64Unaligned(base.add(i)) }
        let m = swarHasZero(w ^ 0x0A0A0A0A0A0A0A0A)
        if m != 0 {
            return Some(i + ((m.trailingZeros() as uint) >> 3))
        }
        i += 8
    }
    while i < len {
        if buf[i] == 10 {
            return Some(i)
        }
        i += 1
    }
    None
}

/// Finds the first index of `\r\n` in `buf` starting at `from`.
internal func findCrlf(buf: &[uint8], from: uint) -> Option<uint> {
    let len = buf.len()
    if len < from + 2 {
        return None
    }
    var pos = from + 1
    while pos < len {
        let Some(idx) = findLfFast(buf, pos) else {
            return None
        }
        if buf[idx - 1] == 13 {
            return Some(idx - 1)
        }
        pos = idx + 1
    }
    None
}

/// Finds the end of the HTTP header block (`\r\n\r\n`), returning the byte
/// index right after the terminating `\r\n\r\n`.
internal func findHeaderEnd(buf: &[uint8]) -> Option<uint> {
    let len = buf.len()
    if len < 4 {
        return None
    }
    var pos: uint = 3
    while pos < len {
        let Some(idx) = findLfFast(buf, pos) else {
            return None
        }
        if buf[idx - 1] == 13 && buf[idx - 2] == 10 && buf[idx - 3] == 13 {
            return Some(idx + 1)
        }
        pos = idx + 1
    }
    None
}

/// Checks whether a byte slice is pure ASCII (`< 128`) using 64-bit SWAR
/// (8 bytes/iteration) and falls back to `fromUtf8` only if any high bit is set.
func validateUtf8Fast(bytes: &[uint8]) -> bool {
    let len = bytes.len()
    let base = bytes.asPtr()
    var i: uint = 0
    while i + 8 <= len {
        let w = unsafe { loadU64Unaligned(base.add(i)) }
        if (w & 0x8080808080808080) != 0 {
            return fromUtf8(bytes).isOk()
        }
        i += 8
    }
    while i < len {
        if bytes[i] >= 128 {
            return fromUtf8(bytes).isOk()
        }
        i += 1
    }
    true
}

/// Parses a `Content-Length` value (possibly comma-separated duplicates per
/// RFC 9112 §6.3) directly from bytes with zero heap allocations.
func parseContentLengthValue(val: &[uint8], parsedLen: &mut Option<uint64>) -> HttpResult<()> {
    var start: uint = 0
    let len = val.len()
    loop {
        var end = start
        while end < len && val[end] != 44 { // ','
            end += 1
        }
        var s = start
        var e = end
        while s < e && (val[s] == 32 || val[s] == 9) { s += 1 }
        while e > s && (val[e - 1] == 32 || val[e - 1] == 9) { e -= 1 }
        if s == e {
            return Err(Error.new(ErrorKind.InvalidHeader, "invalid Content-Length"))
        }
        var n: uint64 = 0
        var k = s
        while k < e {
            let d = val[k]
            if d < 48 || d > 57 {
                return Err(Error.new(ErrorKind.InvalidHeader, "invalid Content-Length"))
            }
            let digit = (d - 48) as uint64
            if n > (uint64.MAX - digit) / 10 {
                return Err(Error.new(ErrorKind.InvalidHeader, "Content-Length overflow"))
            }
            n = n * 10 + digit
            k += 1
        }
        match *parsedLen {
            Some(prev) if prev != n => {
                return Err(Error.new(ErrorKind.InvalidHttp, "conflicting Content-Length headers"))
            }
            _ => *parsedLen = Some(n)
        }
        if end >= len {
            break
        }
        start = end + 1
    }
    Ok(())
}

/// Zero-copy, zero-allocation server-side HTTP/1.1 request head parser.
///
/// `rawHead` must end immediately after the terminating `\r\n\r\n` and must
/// not exceed `MAX_HEADER_BYTES`.
internal func parseRequestHeadBytes(rawHead: Bytes) -> HttpResult<ParsedServerRequest> {
    let buf = rawHead.asSlice()
    let headerEnd = buf.len()
    let Some(lineEnd) = findCrlf(buf, 0) else {
        return Err(Error.new(ErrorKind.InvalidHttp, "malformed request line"))
    }
    if !validateUtf8Fast(&buf[0..lineEnd]) {
        return Err(Error.new(ErrorKind.InvalidHttp, "request line is not valid UTF-8"))
    }

    // Locate the two spaces separating METHOD SP TARGET SP VERSION.
    var sp1: uint = 0
    var foundSp1 = false
    while sp1 < lineEnd {
        if buf[sp1] == 32 {
            foundSp1 = true
            break
        }
        sp1 += 1
    }
    if !foundSp1 {
        return Err(Error.new(ErrorKind.InvalidHttp, "invalid request line"))
    }
    var sp2 = sp1 + 1
    var foundSp2 = false
    while sp2 < lineEnd {
        if buf[sp2] == 32 {
            foundSp2 = true
            break
        }
        sp2 += 1
    }
    if !foundSp2 || sp2 == sp1 + 1 {
        return Err(Error.new(ErrorKind.InvalidHttp, "invalid request line"))
    }
    let targetStart = sp1 + 1
    let targetEnd = sp2
    let verStart = sp2 + 1
    let verLen = lineEnd - verStart
    let version = if verLen == 8
        && buf[verStart] == 72 && buf[verStart + 1] == 84 && buf[verStart + 2] == 84
        && buf[verStart + 3] == 80 && buf[verStart + 4] == 47 && buf[verStart + 5] == 49
        && buf[verStart + 6] == 46
    {
        if buf[verStart + 7] == 49 {
            Version.Http11
        } else if buf[verStart + 7] == 48 {
            Version.Http10
        } else {
            return Err(Error.new(ErrorKind.InvalidHttp, "unsupported HTTP version"))
        }
    } else {
        return Err(Error.new(ErrorKind.InvalidHttp, "unsupported HTTP version"))
    }

    let methodStr = unsafe { fromUtf8Unchecked(&buf[0..sp1]) }
    let method = Method.parse(methodStr)?

    // Single-pass header parse: validate, store zero-copy spans, and inspect
    // Host / Content-Length / Transfer-Encoding / Connection simultaneously.
    var headers = HeaderMap.new()
    var hostSpan: Option<(uint, uint)> = None
    var hasHost = false
    var hasTe = false
    var hasChunked = false
    var hasCl = false
    var parsedCl: Option<uint64> = None
    var connClose = false
    var connKeepAlive = false

    var pos = lineEnd + 2
    let headersEnd = headerEnd - 2
    while pos < headersEnd {
        let Some(eol) = findCrlf(buf, pos) else {
            return Err(Error.new(ErrorKind.InvalidHeader, "unterminated header line"))
        }
        if eol == pos {
            break
        }
        // Find `:` in pos..eol.
        var colon = pos
        var foundColon = false
        while colon < eol {
            if buf[colon] == 58 { // ':'
                foundColon = true
                break
            }
            colon += 1
        }
        if !foundColon {
            return Err(Error.new(ErrorKind.InvalidHeader, "missing `:` in header"))
        }
        let nameBytes = &buf[pos..colon]
        if !isValidTokenBytes(nameBytes) {
            return Err(Error.new(ErrorKind.InvalidHeader, "invalid header name"))
        }
        var valStart = colon + 1
        var valEnd = eol
        while valStart < valEnd && (buf[valStart] == 32 || buf[valStart] == 9) {
            valStart += 1
        }
        while valEnd > valStart && (buf[valEnd - 1] == 32 || buf[valEnd - 1] == 9) {
            valEnd -= 1
        }
        let valBytes = &buf[valStart..valEnd]
        if !validateHeaderValueFast(valBytes) {
            return Err(Error.new(ErrorKind.InvalidHeader, "invalid header value"))
        }

        let kind = HeaderKind.fromBytes(nameBytes)
        if kind == HeaderKind.Host {
            if !hasHost {
                hostSpan = Some((valStart, valEnd))
                hasHost = true
            }
        } else if kind == HeaderKind.Connection {
            if containsIgnoreAsciiCaseBytes(valBytes, "close".asBytes()) {
                connClose = true
            }
            if containsIgnoreAsciiCaseBytes(valBytes, "keep-alive".asBytes()) {
                connKeepAlive = true
            }
        } else if kind == HeaderKind.TransferEncoding {
            hasTe = true
            if containsIgnoreAsciiCaseBytes(valBytes, "chunked".asBytes()) {
                hasChunked = true
            }
        } else if kind == HeaderKind.ContentLength {
            hasCl = true
            parseContentLengthValue(valBytes, &mut parsedCl)?
        }

        headers.appendSpan(
            kind,
            pos as uint32,
            (colon - pos) as uint32,
            valStart as uint32,
            (valEnd - valStart) as uint32,
        )
        pos = eol + 2
    }

    if version == Version.Http11 && !hasHost {
        return Err(Error.new(ErrorKind.InvalidHttp, "HTTP/1.1 request missing Host header"))
    }
    let bodyMode = if hasTe {
        if hasCl {
            return Err(Error.new(ErrorKind.InvalidHttp, "message contains both Transfer-Encoding and Content-Length"))
        }
        if !hasChunked {
            return Err(Error.new(ErrorKind.InvalidHttp, "unsupported Transfer-Encoding without chunked"))
        }
        BodyMode.Chunked
    } else if hasCl {
        let len = parsedCl.unwrapOr(0)
        if len == 0 { BodyMode.Empty } else { BodyMode.Fixed(len) }
    } else {
        BodyMode.Empty
    }

    let keepAlive = if connClose {
        false
    } else {
        match version {
            Version.Http11 => true
            Version.Http10 => connKeepAlive
        }
    }

    let url = Url.fromTargetBytes(&rawHead, targetStart, targetEnd, hostSpan)?
    headers.setRawHead(rawHead)

    Ok(ParsedServerRequest {
        method,
        url,
        version,
        headers,
        bodyMode,
        keepAlive,
    })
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

    var hasTe = false
    var hasChunked = false
    var hasCl = false
    var parsedLen: Option<uint64> = None
    let total = headers.len()
    var i: uint = 0
    while i < total {
        let kind = headers.kindAt(i)
        if kind == HeaderKind.TransferEncoding {
            hasTe = true
            let (_, val) = headers.entryAt(i)
            if containsIgnoreAsciiCase(val, "chunked") {
                hasChunked = true
            }
        } else if kind == HeaderKind.ContentLength {
            hasCl = true
            let (_, val) = headers.entryAt(i)
            parseContentLengthValue(val.asBytes(), &mut parsedLen)?
        }
        i += 1
    }

    if hasTe {
        if hasCl {
            return Err(Error.new(ErrorKind.InvalidHttp, "message contains both Transfer-Encoding and Content-Length"))
        }
        if hasChunked {
            return Ok(BodyMode.Chunked)
        }
        if isRequest {
            return Err(Error.new(ErrorKind.InvalidHttp, "unsupported Transfer-Encoding without chunked"))
        }
        return Ok(BodyMode.UntilEof)
    }

    if hasCl {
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
    let total = headers.len()
    var i: uint = 0
    var sawKeepAlive = false
    while i < total {
        if headers.kindAt(i) == HeaderKind.Connection {
            let (_, v) = headers.entryAt(i)
            if containsIgnoreAsciiCase(v, "close") {
                return false
            }
            if containsIgnoreAsciiCase(v, "keep-alive") {
                sawKeepAlive = true
            }
        }
        i += 1
    }
    match version {
        Version.Http11 => true
        Version.Http10 => sawKeepAlive
    }
}

/// Appends an unsigned decimal integer directly into `out` with zero heap
/// allocations.
func appendUint(out: &mut ByteBuffer, var n: uint) {
    if n == 0 {
        out.push(48)
        return
    }
    var digits: [uint8; 20] = [0; 20]
    var pos: uint = 20
    while n > 0 {
        pos -= 1
        digits[pos] = 48 + (n % 10) as uint8
        n /= 10
    }
    out.extendFromSlice(&digits[pos..20])
}

/// Appends an HTTP status line directly into `out`, using static slices for
/// common HTTP/1.1 statuses.
func appendStatusLine(out: &mut ByteBuffer, version: Version, status: StatusCode) {
    if version == Version.Http11 {
        let code = status.asUint16()
        if code == 200 { out.extendFromSlice("HTTP/1.1 200 OK\r\n".asBytes()); return }
        if code == 404 { out.extendFromSlice("HTTP/1.1 404 Not Found\r\n".asBytes()); return }
        if code == 204 { out.extendFromSlice("HTTP/1.1 204 No Content\r\n".asBytes()); return }
        if code == 201 { out.extendFromSlice("HTTP/1.1 201 Created\r\n".asBytes()); return }
        if code == 304 { out.extendFromSlice("HTTP/1.1 304 Not Modified\r\n".asBytes()); return }
        if code == 302 { out.extendFromSlice("HTTP/1.1 302 Found\r\n".asBytes()); return }
        if code == 301 { out.extendFromSlice("HTTP/1.1 301 Moved Permanently\r\n".asBytes()); return }
        if code == 400 { out.extendFromSlice("HTTP/1.1 400 Bad Request\r\n".asBytes()); return }
        if code == 401 { out.extendFromSlice("HTTP/1.1 401 Unauthorized\r\n".asBytes()); return }
        if code == 403 { out.extendFromSlice("HTTP/1.1 403 Forbidden\r\n".asBytes()); return }
        if code == 405 { out.extendFromSlice("HTTP/1.1 405 Method Not Allowed\r\n".asBytes()); return }
        if code == 413 { out.extendFromSlice("HTTP/1.1 413 Payload Too Large\r\n".asBytes()); return }
        if code == 500 { out.extendFromSlice("HTTP/1.1 500 Internal Server Error\r\n".asBytes()); return }
        if code == 502 { out.extendFromSlice("HTTP/1.1 502 Bad Gateway\r\n".asBytes()); return }
        if code == 503 { out.extendFromSlice("HTTP/1.1 503 Service Unavailable\r\n".asBytes()); return }
    }
    out.extendFromSlice(version.asStr().asBytes())
    out.push(32)
    appendUint(out, status.asUint16() as uint)
    let reason = status.canonicalReason()
    if !reason.isEmpty() {
        out.push(32)
        out.extendFromSlice(reason.asBytes())
    }
    out.extendFromSlice("\r\n".asBytes())
}

/// Encodes an HTTP/1.1 request to a `ByteBuffer`.
public func encodeRequest(req: &Request, keepAlive: bool) -> HttpResult<ByteBuffer> {
    var out = ByteBuffer.withCapacity(256 + req.body.len())
    let target = req.url.requestTarget()
    out.extendFromSlice(req.method.asStr().asBytes())
    out.push(32)
    out.extendFromSlice(target.asBytes())
    out.push(32)
    out.extendFromSlice(req.version.asStr().asBytes())
    out.extendFromSlice("\r\n".asBytes())

    var hasHost = false
    var hasConn = false
    var hasCl = false
    var hasTe = false
    let total = req.headers.len()
    var i: uint = 0
    while i < total {
        let kind = req.headers.kindAt(i)
        if kind == HeaderKind.Host { hasHost = true }
        else if kind == HeaderKind.Connection { hasConn = true }
        else if kind == HeaderKind.ContentLength { hasCl = true }
        else if kind == HeaderKind.TransferEncoding { hasTe = true }
        i += 1
    }

    if !hasHost {
        let host = req.url.hostHeader()
        if !host.isEmpty() {
            out.extendFromSlice("host: ".asBytes())
            out.extendFromSlice(host.asBytes())
            out.extendFromSlice("\r\n".asBytes())
        }
    }
    if !hasConn {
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
    if hasBody && !hasCl && !hasTe {
        out.extendFromSlice("content-length: ".asBytes())
        appendUint(&mut out, req.body.len())
        out.extendFromSlice("\r\n".asBytes())
    }

    i = 0
    while i < total {
        let kind = req.headers.kindAt(i)
        let (name, value) = req.headers.entryAt(i)
        if kind == HeaderKind.Other && !isValidToken(name) {
            return Err(Error.fromString(ErrorKind.InvalidHeader, format("invalid header name `{name}`")))
        }
        if !isValidHeaderValue(value) {
            return Err(Error.fromString(ErrorKind.InvalidHeader, format("invalid header value for `{name}`")))
        }
        out.extendFromSlice(name.asBytes())
        out.extendFromSlice(": ".asBytes())
        out.extendFromSlice(value.asBytes())
        out.extendFromSlice("\r\n".asBytes())
        i += 1
    }
    out.extendFromSlice("\r\n".asBytes())
    if !req.body.isEmpty() {
        out.extendFromSlice(req.body.asSlice())
    }
    Ok(out)
}

/// Appends an encoded HTTP/1.1 response directly into `out` with zero heap
/// allocations (beyond growing `out` if needed).
///
/// When `inlineBody` is `false` and the response has a non-empty body that is
/// not suppressed, the body is omitted from `out` and this function returns
/// `Ok(true)` so the caller can transmit header + body via `writeVectored`.
internal func encodeResponseInto(
    out: &mut ByteBuffer,
    res: &Response,
    keepAlive: bool,
    explicitKeepAlive: bool,
    suppressBody: bool,
    dateLine: Option<&[uint8]>,
    inlineBody: bool,
) -> HttpResult<bool> {
    appendStatusLine(out, res.version, res.status)

    var hasCl = false
    var hasTe = false
    var hasConn = false
    var hasDate = false
    let total = res.headers.len()
    var i: uint = 0
    while i < total {
        let kind = res.headers.kindAt(i)
        if kind == HeaderKind.ContentLength { hasCl = true }
        else if kind == HeaderKind.TransferEncoding { hasTe = true }
        else if kind == HeaderKind.Connection { hasConn = true }
        else if kind == HeaderKind.Date { hasDate = true }
        i += 1
    }

    let noBodyStatus = res.status.isInformational()
        || res.status == StatusCode.NO_CONTENT
        || res.status == StatusCode.NOT_MODIFIED
    if !noBodyStatus && !hasCl && !hasTe {
        out.extendFromSlice("content-length: ".asBytes())
        appendUint(out, res.body.len())
        out.extendFromSlice("\r\n".asBytes())
    }
    if !hasConn {
        if !keepAlive {
            out.extendFromSlice("connection: close\r\n".asBytes())
        } else if explicitKeepAlive || res.version == Version.Http10 {
            out.extendFromSlice("connection: keep-alive\r\n".asBytes())
        }
    }

    i = 0
    while i < total {
        let kind = res.headers.kindAt(i)
        let (name, value) = res.headers.entryAt(i)
        if kind == HeaderKind.Other && !isValidToken(name) {
            return Err(Error.fromString(ErrorKind.InvalidHeader, format("invalid header name `{name}`")))
        }
        if !isValidHeaderValue(value) {
            return Err(Error.fromString(ErrorKind.InvalidHeader, format("invalid header value for `{name}`")))
        }
        out.extendFromSlice(name.asBytes())
        out.extendFromSlice(": ".asBytes())
        out.extendFromSlice(value.asBytes())
        out.extendFromSlice("\r\n".asBytes())
        i += 1
    }
    if !hasDate {
        if let Some(dl) = dateLine {
            out.extendFromSlice(dl)
        }
    }
    out.extendFromSlice("\r\n".asBytes())

    if !suppressBody && !noBodyStatus && !res.body.isEmpty() {
        if inlineBody {
            out.extendFromSlice(res.body.asSlice())
            return Ok(false)
        }
        return Ok(true)
    }
    Ok(false)
}

/// Encodes an HTTP/1.1 response to a `ByteBuffer`.
public func encodeResponse(res: &Response, keepAlive: bool, suppressBody: bool) -> HttpResult<ByteBuffer> {
    var out = ByteBuffer.withCapacity(256 + res.body.len())
    let _ = encodeResponseInto(&mut out, res, keepAlive, false, suppressBody, None, true)?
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
