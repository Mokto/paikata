//! `HttpEncoding` content codings of the ZAP 2.17 network add-on, decoding exactly as its
//! `java.util.zip` streams do.

use flate2::{Crc, Decompress, FlushDecompress, Status};
use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentEncoding {
    Gzip,
    Deflate,
    /// Only selected where brotli4j has a native library (linux-x86_64, not linux-aarch64);
    /// not decodable here.
    Brotli,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodingError {
    /// The Java coding throws an `IOException`.
    Malformed,
    /// The Java coding would succeed or fail; this port cannot tell.
    Unsupported,
    /// The decoded content would exceed [`MAX_DECODED`]; Java would keep inflating.
    TooLarge,
}

/// Bound on decoded content, against decompression bombs.
pub const MAX_DECODED: usize = 64 << 20;

impl ContentEncoding {
    /// The network add-on's `ContentEncodingsHandler` for a `Content-Encoding` header value:
    /// at most one coding, by case-sensitive substring. Brotli is taken as available, as on
    /// linux-x86_64.
    pub fn from_header(value: Option<&str>) -> Option<Self> {
        let value = value?;
        if value.contains("deflate") {
            Some(Self::Deflate)
        } else if value.contains("gzip") {
            Some(Self::Gzip)
        } else if value.contains("br") {
            Some(Self::Brotli)
        } else {
            None
        }
    }

    /// `HttpEncoding.decode`.
    pub fn decode(self, content: &[u8]) -> Result<Vec<u8>, CodingError> {
        if self == Self::Brotli {
            return Err(CodingError::Unsupported);
        }
        if content.is_empty() {
            return Ok(Vec::new());
        }
        match self {
            Self::Gzip => gunzip(content),
            _ => inflate(content),
        }
    }
}

fn bounded(out: &[u8]) -> Result<(), CodingError> {
    if out.len() > MAX_DECODED {
        return Err(CodingError::TooLarge);
    }
    Ok(())
}

// HttpEncodingDeflate: zlib or raw by the first two bytes (Apache HttpClient's heuristic),
// trailing bytes after the stream end ignored, a preset dictionary ends the stream silently.
fn inflate(content: &[u8]) -> Result<Vec<u8>, CodingError> {
    use CodingError::Malformed;
    let [b1, b2, ..] = *content else {
        return Err(Malformed);
    };
    let (b1, b2) = (u32::from(b1), u32::from(b2));
    let zlib = b1 & 0xf == 8 && b1 >> 4 <= 7 && ((b1 << 8) | b2) % 31 == 0;
    let mut z = Decompress::new(zlib);
    let mut out = Vec::new();
    loop {
        out.reserve(content.len().max(4096));
        let (in0, out0) = (z.total_in(), z.total_out());
        let status = z.decompress_vec(&content[in0 as usize..], &mut out, FlushDecompress::None);
        bounded(&out)?;
        match status {
            Ok(Status::StreamEnd) => return Ok(out),
            Ok(_) => {}
            Err(e) if e.needs_dictionary().is_some() => return Ok(out),
            Err(_) => return Err(Malformed),
        }
        let starved = z.total_in() as usize == content.len() && out.len() < out.capacity();
        if starved || (z.total_in(), z.total_out()) == (in0, out0) {
            return Err(Malformed);
        }
    }
}

/// GZIPInputStream over a ByteArrayInputStream: headers and trailers are read through the
/// unconsumed part of the 512-byte inflater buffer first, then the underlying stream.
struct GzSource<'a> {
    data: &'a [u8],
    pos: usize,
    buf: Range<usize>,
}

impl GzSource<'_> {
    fn byte(&mut self) -> Option<u8> {
        let i = if self.buf.is_empty() {
            self.pos += 1;
            self.pos - 1
        } else {
            self.buf.start += 1;
            self.buf.start - 1
        };
        self.data.get(i).copied()
    }

    fn header(&mut self) -> Option<()> {
        let mut seen = Vec::new();
        let mut take = |s: &mut Self, n: usize| -> Option<u64> {
            let mut v = 0;
            for i in 0..n {
                let b = s.byte()?;
                seen.push(b);
                v |= u64::from(b) << (8 * i.min(7));
            }
            Some(v)
        };
        if take(self, 2)? != 0x8b1f || take(self, 1)? != 8 {
            return None;
        }
        let flg = take(self, 1)?;
        take(self, 6)?;
        if flg & 4 != 0 {
            let len = take(self, 2)?;
            for _ in 0..len {
                take(self, 1)?;
            }
        }
        for flag in [8, 16] {
            if flg & flag != 0 {
                while take(self, 1)? != 0 {}
            }
        }
        if flg & 2 != 0 {
            let mut crc = Crc::new();
            crc.update(&seen);
            let stored = u16::from_le_bytes([self.byte()?, self.byte()?]);
            if stored != crc.sum() as u16 {
                return None;
            }
        }
        Some(())
    }

    fn fill(&mut self) -> Option<()> {
        let n = (self.data.len() - self.pos.min(self.data.len())).min(512);
        (n > 0).then(|| {
            self.buf = self.pos..self.pos + n;
            self.pos += n;
        })
    }
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, CodingError> {
    use CodingError::Malformed;
    let mut src = GzSource {
        data,
        pos: 0,
        buf: 0..0,
    };
    src.header().ok_or(Malformed)?;
    let mut out = Vec::new();
    loop {
        let start = out.len();
        let mut z = Decompress::new(false);
        loop {
            out.reserve(data.len().max(4096));
            let (in0, out0) = (z.total_in(), z.total_out());
            let status = z
                .decompress_vec(&data[src.buf.clone()], &mut out, FlushDecompress::None)
                .map_err(|_| Malformed)?;
            src.buf.start += (z.total_in() - in0) as usize;
            bounded(&out)?;
            if status == Status::StreamEnd {
                break;
            }
            if src.buf.is_empty() && out.len() < out.capacity() {
                src.fill().ok_or(Malformed)?;
            } else if (z.total_in(), z.total_out()) == (in0, out0) {
                return Err(Malformed);
            }
        }
        let mut crc = Crc::new();
        crc.update(&out[start..]);
        let mut word = || -> Option<u32> {
            Some(u32::from_le_bytes([
                src.byte()?,
                src.byte()?,
                src.byte()?,
                src.byte()?,
            ]))
        };
        if word() != Some(crc.sum()) || word() != Some((out.len() - start) as u32) {
            return Err(Malformed);
        }
        // Trailing bytes start another member if they hold a valid header, else are ignored.
        if src.header().is_none() {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::charset::oracle::{cases, check, hex, unhex};
    use super::*;

    const GZIP: &str = "1f8b08000000000000ff4b4e4c3bbc52c11100b7a5e6d407000000";
    const DECODED: &[u8] = "café A".as_bytes();

    #[derive(serde::Deserialize)]
    struct Case {
        coding: String,
        base64: String,
        zap: Option<Decoded>,
    }

    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct Decoded {
        length: usize,
        sha256: String,
    }

    #[test]
    fn decodes_every_recorded_body_as_zap() {
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let file = "body-coding.jsonl";
        let all: Vec<Case> = cases(file);
        let differences: Vec<_> = all
            .iter()
            .filter_map(|c| {
                let coding = match c.coding.as_str() {
                    "gzip" => ContentEncoding::Gzip,
                    _ => ContentEncoding::Deflate,
                };
                let input = base64::engine::general_purpose::STANDARD
                    .decode(&c.base64)
                    .unwrap();
                let port = match coding.decode(&input) {
                    Ok(out) => Ok(Some(Decoded {
                        length: out.len(),
                        sha256: hex(&Sha256::digest(&out)),
                    })),
                    Err(CodingError::Malformed) => Ok(None),
                    Err(e) => Err(e),
                };
                (port.as_ref() != Ok(&c.zap))
                    .then(|| format!("{} {}: zap {:?} port {port:?}", c.coding, c.base64, c.zap))
            })
            .collect();
        check(file, all.len(), &differences);
    }

    #[test]
    fn selects_one_coding_as_the_network_add_on() {
        use ContentEncoding::{Brotli, Deflate, Gzip};
        for (value, coding) in [
            (Some("gzip"), Some(Gzip)),
            (Some("x-gzip"), Some(Gzip)),
            (Some("GZIP"), None),
            (Some("gzip, deflate"), Some(Deflate)),
            (Some("br"), Some(Brotli)),
            (Some("identity"), None),
            (Some(""), None),
            (None, None),
        ] {
            assert_eq!(ContentEncoding::from_header(value), coding, "{value:?}");
        }
    }

    // From body-z-cases.txt runs of HttpEncodingGzip/HttpEncodingDeflate.decode.
    #[test]
    fn decodes_gzip_as_gzip_input_stream() {
        let gzip = |h: &str| ContentEncoding::Gzip.decode(&unhex(h));
        assert_eq!(gzip(GZIP).unwrap(), DECODED);
        assert_eq!(gzip(&format!("{GZIP}0000000000")).unwrap(), DECODED);
        assert_eq!(gzip(&format!("{GZIP}1f8b")).unwrap(), DECODED);
        assert_eq!(
            gzip(&format!("{GZIP}{GZIP}")).unwrap(),
            [DECODED, DECODED].concat()
        );
        // A complete second header commits to a second member.
        assert_eq!(
            gzip(&format!("{GZIP}1f8b0800000000000000")),
            Err(CodingError::Malformed)
        );
        assert_eq!(gzip(&GZIP[..GZIP.len() - 2]), Err(CodingError::Malformed));
        assert_eq!(gzip("").unwrap(), b"");
        assert_eq!(gzip("636166"), Err(CodingError::Malformed));
    }

    #[test]
    fn decodes_deflate_as_zlib_or_raw() {
        let deflate = |h: &str| ContentEncoding::Deflate.decode(&unhex(h));
        assert_eq!(deflate("789c4b4e4c3bbc52c111000c8802f8").unwrap(), DECODED);
        assert_eq!(
            deflate("789c4b4e4c3bbc52c111000c8802f8ffff").unwrap(),
            DECODED
        );
        assert_eq!(deflate("4b4e4c3bbc52c11100").unwrap(), DECODED);
        assert_eq!(
            deflate("789c4b4e4c3bbc52c11100"),
            Err(CodingError::Malformed)
        );
        assert_eq!(deflate("78"), Err(CodingError::Malformed));
        assert_eq!(deflate("0300").unwrap(), b"");
        // A preset dictionary ends the stream without output.
        assert_eq!(deflate("78bb00000000").unwrap(), b"");
        assert_eq!(deflate("78bb"), Err(CodingError::Malformed));
        assert_eq!(
            ContentEncoding::Brotli.decode(b"x"),
            Err(CodingError::Unsupported)
        );
    }
}
