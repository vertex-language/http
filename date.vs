// Zero-allocation, per-second cached RFC 9110 IMF-fixdate formatter
// (`date: Tue, 08 Dec 2026 05:03:49 GMT\r\n`, always 37 bytes).

package http

import { Timestamp } from "time"

const WEEKDAYS: &static string = "SunMonTueWedThuFriSat"
const MONTHS: &static string = "JanFebMarAprMayJunJulAugSepOctNovDec"

/// Formats a Unix timestamp (seconds since 1970-01-01T00:00:00Z) as a full
/// 37-byte HTTP `date: <IMF-fixdate>\r\n` header line into `out`.
internal func formatHttpDateHeader(unixSecs: int64, out: &mut [uint8; 37]) {
    let secs = if unixSecs < 0 { 0 } else { unixSecs }
    let days = secs / 86400
    let rem = secs % 86400
    let hour = (rem / 3600) as uint
    let min = ((rem % 3600) / 60) as uint
    let sec = (rem % 60) as uint
    let wday = ((days + 4) % 7) as uint

    // Howard Hinnant's civil_from_days algorithm (proleptic Gregorian calendar).
    let z = days + 719468
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097
    let doe = (z - era * 146097) as uint64
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
    let y = (yoe as int64) + era * 400
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
    let mp = (5 * doy + 2) / 153
    let day = (doy - (153 * mp + 2) / 5 + 1) as uint
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as uint
    let year = (if month <= 2 { y + 1 } else { y }) as uint

    // "date: "
    out[0] = 100 // d
    out[1] = 97  // a
    out[2] = 116 // t
    out[3] = 101 // e
    out[4] = 58  // :
    out[5] = 32  // ' '

    // Weekday (3 chars) + ", "
    let weekdays = WEEKDAYS.asBytes()
    let wi = wday * 3
    out[6] = weekdays[wi]
    out[7] = weekdays[wi + 1]
    out[8] = weekdays[wi + 2]
    out[9] = 44  // ,
    out[10] = 32 // ' '

    // Day (2 digits) + " "
    out[11] = 48 + (day / 10) as uint8
    out[12] = 48 + (day % 10) as uint8
    out[13] = 32 // ' '

    // Month (3 chars) + " "
    let months = MONTHS.asBytes()
    let mi = (month - 1) * 3
    out[14] = months[mi]
    out[15] = months[mi + 1]
    out[16] = months[mi + 2]
    out[17] = 32 // ' '

    // Year (4 digits) + " "
    out[18] = 48 + ((year / 1000) % 10) as uint8
    out[19] = 48 + ((year / 100) % 10) as uint8
    out[20] = 48 + ((year / 10) % 10) as uint8
    out[21] = 48 + (year % 10) as uint8
    out[22] = 32 // ' '

    // HH:MM:SS + " GMT\r\n"
    out[23] = 48 + (hour / 10) as uint8
    out[24] = 48 + (hour % 10) as uint8
    out[25] = 58 // :
    out[26] = 48 + (min / 10) as uint8
    out[27] = 48 + (min % 10) as uint8
    out[28] = 58 // :
    out[29] = 48 + (sec / 10) as uint8
    out[30] = 48 + (sec % 10) as uint8
    out[31] = 32 // ' '
    out[32] = 71 // G
    out[33] = 77 // M
    out[34] = 84 // T
    out[35] = 13 // \r
    out[36] = 10 // \n
}

/// Lock-free, per-connection 1-second HTTP `Date` header cache.
internal struct DateCache {
    cachedSec: int64
    buf: [uint8; 37]
}

implement DateCache {
    internal func new() -> DateCache {
        DateCache { cachedSec: -1, buf: [0; 37] }
    }

    /// Returns the cached 37-byte `date: ...\r\n` header line for the current
    /// second, re-formatting at most once per second with zero allocations.
    internal func headerLine(&mut self) -> &[uint8] {
        let now = Timestamp.now().asSecs()
        if now != self.cachedSec {
            formatHttpDateHeader(now, &mut self.buf)
            self.cachedSec = now
        }
        &self.buf[0..37]
    }
}
