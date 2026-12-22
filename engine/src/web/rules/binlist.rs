//! commonlib `BinList` / `BinRecord`: Bank Identification Number details for credit card alerts.
//!
//! The data is bin-list-data (<https://github.com/venelinkochev/bin-list-data>), licensed
//! CC BY 4.0 (<https://creativecommons.org/licenses/by/4.0/>), as shipped in ZAP commonlib's
//! binlist-data.csv; `data/binlist.py` keeps only the columns `BinRecord` exposes and re-encodes
//! them into `data/binlist.bin.z`.

use crate::web::pscan::messages;
use flate2::read::ZlibDecoder;
use std::io::Read;
use std::sync::LazyLock;

pub(super) struct BinRecord {
    pub bin: String,
    pub brand: &'static str,
    pub category: &'static str,
    pub issuer: &'static str,
}

struct BinList {
    strings: Vec<Box<str>>,
    keys: Vec<u32>,
    fields: Vec<[u16; 3]>,
}

static LIST: LazyLock<BinList> = LazyLock::new(|| {
    let mut raw = Vec::new();
    ZlibDecoder::new(&include_bytes!("data/binlist.bin.z")[..])
        .read_to_end(&mut raw)
        .expect("embedded binlist data");
    decode(&raw).expect("embedded binlist data")
});

fn decode(raw: &[u8]) -> Option<BinList> {
    let u32_at = |at: usize| Some(u32::from_le_bytes(raw.get(at..at + 4)?.try_into().ok()?));
    let table_len = usize::try_from(u32_at(0)?).ok()?;
    let count = usize::try_from(u32_at(4)?).ok()?;
    let table = std::str::from_utf8(raw.get(8..8 + table_len)?).ok()?;
    let strings = table.split('\n').map(Box::from).collect();
    let mut at = 8 + table_len;
    let (mut keys, mut key) = (Vec::with_capacity(count), 0u32);
    for _ in 0..count {
        let (mut delta, mut shift) = (0u32, 0);
        loop {
            let b = *raw.get(at)?;
            at += 1;
            delta |= u32::from(b & 0x7f) << shift;
            shift += 7;
            if b < 0x80 {
                break;
            }
        }
        key += delta;
        keys.push(key);
    }
    let columns = raw.get(at..at + count * 6)?;
    let column = |c: usize, i: usize| {
        let o = (c * count + i) * 2;
        u16::from_le_bytes([columns[o], columns[o + 1]])
    };
    let fields = (0..count)
        .map(|i| [column(0, i), column(1, i), column(2, i)])
        .collect();
    Some(BinList {
        strings,
        keys,
        fields,
    })
}

/// `BinList.getSingleton().get(candidate)`: the record for the first six UTF-16 units. Every
/// key of binlist-data.csv is six ASCII digits (checked by `data/binlist.py`).
pub(super) fn get(candidate: &str) -> Option<BinRecord> {
    let prefix: Vec<u16> = candidate.encode_utf16().take(6).collect();
    if prefix.len() < 6 || !prefix.iter().all(|u| (0x30..=0x39).contains(u)) {
        return None;
    }
    let key = prefix
        .iter()
        .fold(0u32, |n, &u| n * 10 + u32::from(u - 0x30));
    let list = &*LIST;
    let i = list.keys.binary_search(&key).ok()?;
    let s = |f: usize| &*list.strings[usize::from(list.fields[i][f])];
    Some(BinRecord {
        bin: String::from_utf16_lossy(&prefix),
        brand: s(0),
        category: s(1),
        issuer: s(2),
    })
}

/// `getBinRecString` of 10025 and 10062, with their message prefix.
pub(super) fn record_string(prefix: &str, rec: &BinRecord) -> String {
    let field = |k: &str| messages::string(&format!("{prefix}{k}.field"));
    format!(
        "{} {}\n{} {}\n{} {}\n{} {}",
        field("bin"),
        rec.bin,
        field("brand"),
        rec.brand,
        field("category"),
        rec.category,
        field("issuer"),
        rec.issuer
    )
}

#[cfg(test)]
mod tests {
    use super::get;

    /// Lookups parsed straight from binlist-data.csv by `data/binlist.py`.
    #[test]
    fn matches_csv_sample() {
        let sample = include_str!("data/binlist-sample.tsv");
        let mut hits = 0;
        for line in sample.lines() {
            let mut cols = line.split('\t');
            let bin = cols.next().unwrap();
            let rest: Vec<&str> = cols.collect();
            let got = get(&format!("{bin}1234567890"));
            match rest[..] {
                [brand, category, issuer] => {
                    let r = got.unwrap_or_else(|| panic!("{bin} missing"));
                    assert_eq!(
                        (r.bin.as_str(), r.brand, r.category, r.issuer),
                        (bin, brand, category, issuer)
                    );
                    hits += 1;
                }
                [] => assert!(got.is_none(), "{bin} should miss"),
                _ => panic!("bad sample line {line:?}"),
            }
        }
        assert!(hits > 200, "{hits}");
        assert_eq!(super::LIST.keys.len(), 374_788);
        assert!(get("002102").is_some());
        assert!(get("00210").is_none());
        assert!(get("0021 02").is_none());
        assert!(get("００２１０２").is_none());
    }
}
