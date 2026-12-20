// Protocol upgrades (`101 Switching Protocols`): `Upgraded`, the connection a
// server's upgrade hook or `Client.upgrade` hands over, and the hook a
// `Response` carries. WebSockets are built on this; so are other protocols
// that start as HTTP/1.1.

package http

import { Reader, Writer, Slice as IoSlice } from "io"
import "io"
import { Bytes } from "bytes"
import { Arc, Mutex } from "sync"
import { Debug, Formatter, Error as FmtError } from "fmt"
import tls from "tls"

/// A byte stream that can be read, written and sent to another thread: what
/// `Upgraded` holds.
internal trait Transport: Reader + Writer + Send {}

implement<T: Reader + Writer + Send> Transport for T {}

/// A connection taken over from HTTP after a `101 Switching Protocols`
/// response: hyper's `Upgraded`, Go's hijacked `net.Conn`.
///
/// Reading returns any bytes `http` had already read past the HTTP head
/// first, then reads the connection, so nothing the peer sent is lost.
///
/// ```vertex
/// Response.switchingProtocols("my-protocol").withUpgrade(async func(var io: Upgraded) {
///     let _ = io.writeAll("hello".asBytes()).await
/// })
/// ```
public struct Upgraded {
    io: Box<dyn Transport + Send>
    readAhead: Bytes
    tlsInfo: Option<Arc<tls.ConnectionInfo>>
}

implement Upgraded {
    /// Wraps `io`, with `readAhead` returned by the first reads. For tests
    /// and transports that do their own handshake.
    public func new<S: Reader + Writer + Send + static>(io: S, readAhead: Bytes) -> Upgraded {
        Upgraded { io: Box.new(io), readAhead, tlsInfo: None }
    }

    internal func withTlsInfo(var self, info: Option<Arc<tls.ConnectionInfo>>) -> Upgraded {
        self.tlsInfo = info
        self
    }

    /// The TLS details when the connection was HTTPS.
    public func tls(&self) -> Option<&tls.ConnectionInfo> {
        match &self.tlsInfo {
            Some(info) => Some(&**info)
            None => None
        }
    }

    /// Bytes read ahead of the HTTP head that `read` hasn't returned yet.
    public func readAhead(&self) -> &[uint8] { self.readAhead.asSlice() }
}

implement Reader for Upgraded {
    async func read(&mut self, buf: &mut [uint8]) raises io.Error -> uint {
        if !self.readAhead.isEmpty() {
            let n = if buf.len() < self.readAhead.len() { buf.len() } else { self.readAhead.len() }
            buf[..n].copyFromSlice(&self.readAhead.asSlice()[..n])
            self.readAhead.advance(n)
            return n
        }
        self.io.read(buf).await?
    }
}

implement Writer for Upgraded {
    async func write(&mut self, buf: &[uint8]) raises io.Error -> uint { self.io.write(buf).await? }
    async func writeVectored(&mut self, bufs: &[IoSlice]) raises io.Error -> uint { self.io.writeVectored(bufs).await? }
    async func flush(&mut self) raises io.Error { self.io.flush().await? }
    async func close(&mut self) raises io.Error { self.io.close().await? }
}

implement Debug for Upgraded {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.debugStruct("Upgraded")
            .field("readAhead", &self.readAhead.len())
            .field("tls", &self.tlsInfo.isSome())
            .finish()?
    }
}

/// What a `Response` runs on the connection after its `101` is written.
internal trait OnUpgrade: Send {
    async func run(&mut self, io: Upgraded)
}

struct HookFn<F> {
    f: Option<F>
}

implement<F: FnOnce(Upgraded) -> Fut + Send, Fut: Future<Output = ()> + Send> OnUpgrade for HookFn<F> {
    async func run(&mut self, io: Upgraded) {
        if let Some(f) = self.f.take() {
            f(io).await
        }
    }
}

/// The hook a `Response` carries. `Response` is `Clone`, so clones share
/// one hook, and it runs at most once.
internal struct UpgradeHook {
    slot: Arc<Mutex<Option<Box<dyn OnUpgrade + Send>>>>
}

implement UpgradeHook {
    internal func new<F: FnOnce(Upgraded) -> Fut + Send + static, Fut: Future<Output = ()> + Send + static>(f: F) -> UpgradeHook {
        let hook: Box<dyn OnUpgrade + Send> = Box.new(HookFn { f: Some(f) })
        UpgradeHook { slot: Arc.new(Mutex.new(Some(hook))) }
    }

    internal func take(&self) -> Option<Box<dyn OnUpgrade + Send>> {
        self.slot.lock().take()
    }
}

implement Clone for UpgradeHook {
    func clone(&self) -> UpgradeHook {
        UpgradeHook { slot: self.slot.clone() }
    }
}

implement Debug for UpgradeHook {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr("UpgradeHook")?
    }
}
