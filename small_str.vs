// Compact 32-byte string storage (`SmallStr`) avoiding heap allocations for
// short strings (≤ 30 bytes inline) and for slices of shared `Bytes` buffers.

package http

import { fromUtf8Unchecked } from "str"
import { Bytes } from "bytes"
import { Debug, Display, Formatter, Error as FmtError } from "fmt"

internal const SMALL_STR_CAP: uint = 30

@derive(Clone)
internal enum SmallStr {
    Inline([uint8; 30], uint8)
    Shared(Bytes)
    Owned(string)
}

implement SmallStr {
    internal func empty() -> SmallStr {
        SmallStr.Inline([0; 30], 0)
    }

    internal func fromStr(s: &string) -> SmallStr {
        let bytes = s.asBytes()
        let len = bytes.len()
        if len <= SMALL_STR_CAP {
            var buf: [uint8; 30] = [0; 30]
            var i: uint = 0
            while i < len {
                buf[i] = bytes[i]
                i += 1
            }
            return SmallStr.Inline(buf, len as uint8)
        }
        SmallStr.Owned(String.from(s))
    }

    internal func fromStrLower(s: &string) -> SmallStr {
        let bytes = s.asBytes()
        let len = bytes.len()
        if len <= SMALL_STR_CAP {
            var buf: [uint8; 30] = [0; 30]
            var i: uint = 0
            while i < len {
                var c = bytes[i]
                if c >= 65 && c <= 90 { c += 32 }
                buf[i] = c
                i += 1
            }
            return SmallStr.Inline(buf, len as uint8)
        }
        SmallStr.Owned(toAsciiLower(s))
    }

    /// Creates a `SmallStr` from a pre-validated UTF-8 byte range inside
    /// `backing`: short slices (≤ 30 bytes) are copied inline with zero
    /// refcount bumps; longer slices share `backing` with zero copies.
    internal func fromValidatedBytes(backing: &Bytes, start: uint, end: uint) -> SmallStr {
        let len = end - start
        if len <= SMALL_STR_CAP {
            let src = backing.asSlice()
            var buf: [uint8; 30] = [0; 30]
            var i: uint = 0
            while i < len {
                buf[i] = src[start + i]
                i += 1
            }
            return SmallStr.Inline(buf, len as uint8)
        }
        SmallStr.Shared(backing.slice(start..end))
    }

    internal func asStr(&self) -> &string {
        match self {
            SmallStr.Inline(buf, len) => unsafe { fromUtf8Unchecked(&buf[0..(*len as uint)]) }
            SmallStr.Shared(b) => unsafe { fromUtf8Unchecked(b.asSlice()) }
            SmallStr.Owned(s) => s.asStr()
        }
    }

    internal func asBytes(&self) -> &[uint8] {
        self.asStr().asBytes()
    }

    internal func len(&self) -> uint {
        match self {
            SmallStr.Inline(_, len) => *len as uint
            SmallStr.Shared(b) => b.len()
            SmallStr.Owned(s) => s.len()
        }
    }

    internal func isEmpty(&self) -> bool {
        self.len() == 0
    }
}

implement PartialEq for SmallStr {
    func eq(&self, other: &SmallStr) -> bool {
        self.asStr() == other.asStr()
    }
}

implement Eq for SmallStr {}

implement Display for SmallStr {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr(self.asStr())?
    }
}

implement Debug for SmallStr {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        Debug.fmt(&self.asStr(), f)?
    }
}
