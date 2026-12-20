// The request URL: scheme, host, port, path and query, in zero-alloc
// `SmallStr` / `Bytes`-backed parts.
//
// Absolute URLs (client requests, redirects, absolute-form targets) are
// parsed and resolved by the `url` package, by the WHATWG URL Standard, so
// `http` sends the URL a browser would. The server's per-request target
// parser stays here: a request target isn't a URL, and the hot path doesn't
// allocate.

package http

import { fromUtf8Unchecked } from "str"
import { Bytes, ByteBuffer } from "bytes"
import { Debug, Display, Formatter, Error as FmtError } from "fmt"
import { Url as WebUrl, ParseError as UrlParseError, IntoUrl } from "url"

/// A parsed HTTP/HTTPS URL (or origin-form request target on the server side).
@derive(Clone, PartialEq, Eq, Debug)
public struct Url {
    scheme: SmallStr
    host: SmallStr
    port: Option<uint16>
    path: SmallStr
    query: Option<SmallStr>
}

implement Url {
    /// Parses an absolute `http://` or `https://` URL, by the WHATWG URL
    /// Standard: percent-encoding, dot segments, IDNA and IP hosts are
    /// handled as browsers handle them, and the fragment is dropped. A URL
    /// with a username or password is refused, as `fetch` refuses it: put
    /// credentials in an `authorization` header.
    public func parse(raw: &string) raises Error -> Url {
        let parsed = try { WebUrl.parse(raw)? } except e {
            raise Error.fromString(ErrorKind.InvalidUrl, format("invalid URL `{raw}`: {e}"))
        }
        Url.fromUrl(&parsed)?
    }

    /// The request URL for a parsed `url.Url`: `http` or `https` only.
    public func fromUrl(u: &WebUrl) raises Error -> Url {
        let scheme = u.scheme()
        if scheme != "http" && scheme != "https" {
            raise Error.fromString(ErrorKind.UnsupportedScheme, format("unsupported URL scheme `{scheme}`"))
        }
        if !u.username().isEmpty() || u.password().isSome() {
            raise Error.new(ErrorKind.InvalidUrl, "a URL with a username or password isn't sent; use an authorization header")
        }
        let Some(hostText) = u.hostStr() else {
            raise Error.fromString(ErrorKind.InvalidUrl, format("no host in URL `{u}`"))
        }
        // `http` keeps IPv6 hosts bare and adds brackets when writing.
        let host = match hostText.stripPrefix("[") {
            Some(inner) => inner.stripSuffix("]").unwrapOr(inner)
            None => hostText
        }
        let query = match u.query() {
            Some(q) => Some(SmallStr.fromStr(q))
            None => None
        }
        Url {
            scheme: SmallStr.fromStr(scheme),
            host: SmallStr.fromStr(host),
            port: u.port(),
            path: SmallStr.fromStr(u.path()),
            query,
        }
    }

    /// This URL as a `url.Url`. Fails only for a server-side target that
    /// came without a `Host` header.
    public func toUrl(&self) raises Error -> WebUrl {
        if self.host.isEmpty() {
            raise Error.new(ErrorKind.InvalidUrl, "a request target without a host isn't an absolute URL")
        }
        try {
            WebUrl.parse(format("{self}").asStr())?
        } except e {
            raise Error.fromString(ErrorKind.InvalidUrl, format("invalid URL `{self}`: {e}"))
        }
    }

    /// Parses an origin-form request target such as `/items?limit=10` (used by
    /// the HTTP server).
    public func fromTarget(target: &string, hostHeader: Option<&string>) raises Error -> Url {
        if target.startsWith("http://") || target.startsWith("https://") {
            return Url.parse(target)?
        }
        if target.isEmpty() || (target.asBytes()[0] != 47 && target != "*") {
            raise Error.fromString(ErrorKind.InvalidHttp, format("invalid request target `{target}`"))
        }
        let (path, query) = splitPathQuery(target)
        let (host, port) = match hostHeader {
            Some(h) if !h.trim().isEmpty() => parseAuthority(h.trim(), h)?
            _ => (SmallStr.empty(), None)
        }
        Url {
            scheme: SmallStr.fromStr("http"),
            host,
            port,
            path,
            query,
        }
    }

    /// Zero-allocation server-side target parser operating directly on byte
    /// spans inside a validated `rawHead: Bytes` buffer.
    internal func fromTargetBytes(
        rawHead: &Bytes,
        targetStart: uint,
        targetEnd: uint,
        hostSpan: Option<(uint, uint)>,
    ) raises Error -> Url {
        let raw = rawHead.asSlice()
        let tLen = targetEnd - targetStart
        if tLen == 0 {
            raise Error.new(ErrorKind.InvalidHttp, "empty request target")
        }
        // Absolute-form target (`http://...` or `https://...`).
        let first = raw[targetStart]
        if first != 47 {
            if tLen == 1 && first == 42 {
                // `*` (OPTIONS *)
            } else {
                let targetStr = unsafe { fromUtf8Unchecked(&raw[targetStart..targetEnd]) }
                if targetStr.startsWith("http://") || targetStr.startsWith("https://") {
                    return Url.parse(targetStr)?
                }
                raise Error.fromString(ErrorKind.InvalidHttp, format("invalid request target `{targetStr}`"))
            }
        }

        // Split path and optional query inside targetStart..targetEnd.
        var qPos: Option<uint> = None
        var i = targetStart
        while i < targetEnd {
            if raw[i] == 63 { // '?'
                qPos = Some(i)
                break
            }
            i += 1
        }
        let (path, query) = match qPos {
            Some(q) => {
                let p = if q == targetStart {
                    SmallStr.fromStr("/")
                } else {
                    SmallStr.fromValidatedBytes(rawHead, targetStart, q)
                }
                (p, Some(SmallStr.fromValidatedBytes(rawHead, q + 1, targetEnd)))
            }
            None => (SmallStr.fromValidatedBytes(rawHead, targetStart, targetEnd), None)
        }

        // Parse optional Host header span into (host, port) with zero allocs.
        let (host, port) = match hostSpan {
            Some((hs, he)) if he > hs => {
                if raw[hs] == 91 { // '[' IPv6 literal
                    let hStr = unsafe { fromUtf8Unchecked(&raw[hs..he]) }
                    parseAuthority(hStr, hStr)?
                } else {
                    var colon: Option<uint> = None
                    var k = he
                    while k > hs {
                        k -= 1
                        if raw[k] == 58 { // ':'
                            colon = Some(k)
                            break
                        }
                    }
                    match colon {
                        Some(c) => {
                            if c == hs {
                                let hStr = unsafe { fromUtf8Unchecked(&raw[hs..he]) }
                                raise Error.fromString(ErrorKind.InvalidUrl, format("empty host in `{hStr}`"))
                            }
                            let p = parsePortBytes(&raw[(c + 1)..he])?
                            (SmallStr.fromValidatedBytes(rawHead, hs, c), Some(p))
                        }
                        None => (SmallStr.fromValidatedBytes(rawHead, hs, he), None)
                    }
                }
            }
            _ => (SmallStr.empty(), None)
        }

        Url {
            scheme: SmallStr.fromStr("http"),
            host,
            port,
            path,
            query,
        }
    }

    public func scheme(&self) -> &string { self.scheme.asStr() }
    public func host(&self) -> &string { self.host.asStr() }
    public func port(&self) -> Option<uint16> { self.port }
    public func path(&self) -> &string { self.path.asStr() }
    public func query(&self) -> Option<&string> {
        match &self.query {
            Some(q) => Some(q.asStr())
            None => None
        }
    }

    /// Effective TCP port (explicit port, or 80 for `http` / 443 for `https`).
    public func effectivePort(&self) -> uint16 {
        match self.port {
            Some(p) => p
            None => if self.scheme.asStr() == "https" { 443 } else { 80 }
        }
    }

    /// `host:port` suitable for `TcpStream.connect`.
    public func socketAddress(&self) -> string {
        let p = self.effectivePort()
        if self.host.asStr().contains(":") && !self.host.asStr().startsWith("[") {
            format("[{}]:{p}", self.host)
        } else {
            format("{}:{p}", self.host)
        }
    }

    /// Value for the HTTP `Host` header (omits default port).
    public func hostHeader(&self) -> string {
        let defaultPort: uint16 = if self.scheme.asStr() == "https" { 443 } else { 80 }
        let formattedHost = if self.host.asStr().contains(":") && !self.host.asStr().startsWith("[") {
            format("[{}]", self.host)
        } else {
            String.from(self.host.asStr())
        }
        match self.port {
            Some(p) if p != defaultPort => format("{formattedHost}:{p}")
            _ => formattedHost
        }
    }

    /// Appends `hostHeader()` to `out` without allocating.
    internal func appendHostHeader(&self, out: &mut ByteBuffer) {
        let host = self.host.asStr()
        let bracket = host.contains(":") && !host.startsWith("[")
        if bracket { out.push(91) }
        out.extendFromSlice(host.asBytes())
        if bracket { out.push(93) }
        let defaultPort: uint16 = if self.scheme.asStr() == "https" { 443 } else { 80 }
        match self.port {
            Some(p) if p != defaultPort => {
                out.push(58)
                appendUint(out, p as uint)
            }
            _ => {}
        }
    }

    /// Appends `requestTarget()` to `out` without allocating.
    internal func appendRequestTarget(&self, out: &mut ByteBuffer) {
        out.extendFromSlice(self.path.asStr().asBytes())
        if let Some(q) = &self.query {
            out.push(63)
            out.extendFromSlice(q.asStr().asBytes())
        }
    }

    /// Origin-form request target (`/path` or `/path?query`).
    public func requestTarget(&self) -> string {
        match &self.query {
            Some(q) => format("{}?{q}", self.path)
            None => String.from(self.path.asStr())
        }
    }

    /// Resolves a redirect `Location` (absolute or relative) against this
    /// URL, as a browser resolves a link on the page at this URL.
    public func resolve(&self, location: &string) raises Error -> Url {
        let base = self.toUrl()?
        let target = try { base.resolve(location.trim())? } except e {
            raise Error.fromString(ErrorKind.InvalidUrl, format("invalid redirect location `{location}`: {e}"))
        }
        Url.fromUrl(&target)?
    }
}

/// Converts any `url.IntoUrl` (a `&string`, a `string`, a `url.Url`) into
/// the request URL, for `Request.get` and the other constructors.
internal func intoRequestUrl<U: IntoUrl>(target: U) raises Error -> Url {
    Url.fromUrl(&target.intoUrl()?)?
}

implement Display for Url {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        if self.host.isEmpty() {
            f.writeStr(self.requestTarget().asStr())?
        } else {
            f.writeStr(format("{}://{}{}", self.scheme, self.hostHeader(), self.requestTarget()).asStr())?
        }
    }
}

func parsePortBytes(b: &[uint8]) raises Error -> uint16 {
    if b.isEmpty() || b.len() > 5 {
        raise Error.new(ErrorKind.InvalidUrl, "invalid port in Host header")
    }
    var val: uint32 = 0
    var i: uint = 0
    while i < b.len() {
        let d = b[i]
        if d < 48 || d > 57 {
            raise Error.new(ErrorKind.InvalidUrl, "invalid port in Host header")
        }
        val = val * 10 + ((d - 48) as uint32)
        i += 1
    }
    if val > 65535 {
        raise Error.new(ErrorKind.InvalidUrl, "port out of range in Host header")
    }
    val as uint16
}

func splitPathQuery(tail: &string) -> (SmallStr, Option<SmallStr>) {
    if tail.isEmpty() {
        return (SmallStr.fromStr("/"), None)
    }
    match tail.find("?") {
        Some(i) => {
            let p = &tail[..i]
            let path = if p.isEmpty() { SmallStr.fromStr("/") } else { SmallStr.fromStr(p) }
            let query = SmallStr.fromStr(&tail[i + 1..])
            (path, Some(query))
        }
        None => (SmallStr.fromStr(tail), None)
    }
}

func parseAuthority(auth: &string, raw: &string) raises Error -> (SmallStr, Option<uint16>) {
    if auth.startsWith("[") {
        let Some(endBracket) = auth.find("]") else {
            raise Error.fromString(ErrorKind.InvalidUrl, format("unclosed IPv6 literal in `{raw}`"))
        }
        let host = SmallStr.fromStr(&auth[1..endBracket])
        let rest = &auth[endBracket + 1..]
        if rest.isEmpty() {
            return (host, None)
        }
        let Some(portStr) = rest.stripPrefix(":") else {
            raise Error.fromString(ErrorKind.InvalidUrl, format("invalid port in `{raw}`"))
        }
        try {
            (host, Some(portStr.parse<uint16>()?))
        } except {
            raise Error.fromString(ErrorKind.InvalidUrl, format("invalid port `{portStr}` in `{raw}`"))
        }
    } else {
        match auth.rfind(":") {
            Some(colon) => {
                let host = SmallStr.fromStr(&auth[..colon])
                let portStr = &auth[colon + 1..]
                if host.isEmpty() {
                    raise Error.fromString(ErrorKind.InvalidUrl, format("empty host in `{raw}`"))
                }
                try {
                    (host, Some(portStr.parse<uint16>()?))
                } except {
                    raise Error.fromString(ErrorKind.InvalidUrl, format("invalid port `{portStr}` in `{raw}`"))
                }
            }
            None => (SmallStr.fromStr(auth), None)
        }
    }
}
