//! `java.nio.charset` decoding as `new String(bytes, charset)` does it on JDK 17 with
//! `jdk.charsets`.

/// A charset `Charset.forName` accepts, by canonical name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Charset(&'static str);

/// `IllegalCharsetNameException` and `UnsupportedCharsetException`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CharsetError {
    Illegal,
    Unsupported,
}

/// Why this port cannot produce the string Java would.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undecodable {
    /// The JDK supports the charset but this port has no decoder for it.
    Unimplemented(&'static str),
    /// Java's string would hold an unpaired surrogate, which a Rust `String` cannot.
    LoneSurrogate,
}

impl Charset {
    pub const ISO_8859_1: Self = Self("ISO-8859-1");
    pub const UTF_8: Self = Self("UTF-8");

    /// `Charset.forName`.
    pub fn for_name(name: &str) -> Result<Self, CharsetError> {
        if !legal_name(name) {
            return Err(CharsetError::Illegal);
        }
        JDK_CHARSETS
            .lines()
            .find(|line| line.split(' ').any(|n| n.eq_ignore_ascii_case(name)))
            .map(|line| Self(line.split(' ').next().unwrap_or(line)))
            .ok_or(CharsetError::Unsupported)
    }

    /// `Charset.name()`.
    pub fn name(self) -> &'static str {
        self.0
    }

    /// `new String(bytes, charset)`: malformed and unmappable input replaced as the JDK does.
    pub fn decode(self, bytes: &[u8]) -> Result<String, Undecodable> {
        use Order::{Big, Little};
        Ok(match self.0 {
            "US-ASCII" => bytes
                .iter()
                .map(|&b| if b < 0x80 { char::from(b) } else { REPL })
                .collect(),
            "ISO-8859-1" => bytes.iter().map(|&b| char::from(b)).collect(),
            "UTF-8" => decode_utf8(bytes),
            "UTF-16" => decode_utf16(bytes, true, Big),
            "x-UTF-16LE-BOM" => decode_utf16(bytes, true, Little),
            "UTF-16BE" => decode_utf16(bytes, false, Big),
            "UTF-16LE" => decode_utf16(bytes, false, Little),
            "UTF-32" => decode_utf32(bytes, None)?,
            "UTF-32BE" | "X-UTF-32BE-BOM" => decode_utf32(bytes, Some(Big))?,
            "UTF-32LE" | "X-UTF-32LE-BOM" => decode_utf32(bytes, Some(Little))?,
            name => {
                let (_, upper) = SINGLE_BYTE
                    .iter()
                    .find(|(n, _)| *n == name)
                    .ok_or(Undecodable::Unimplemented(name))?;
                let upper: Vec<char> = upper.chars().collect();
                bytes
                    .iter()
                    .map(|&b| match b {
                        0..0x80 => char::from(b),
                        _ => upper[usize::from(b - 0x80)],
                    })
                    .collect()
            }
        })
    }
}

const REPL: char = '\u{fffd}';

// `Charset.checkName`.
fn legal_name(name: &str) -> bool {
    !name.is_empty()
        && name.char_indices().all(|(i, c)| {
            c.is_ascii_alphanumeric() || (i > 0 && matches!(c, '-' | '+' | ':' | '_' | '.'))
        })
}

// JDK 17 String(byte[], UTF_8) differs from WHATWG/`from_utf8_lossy`: an encoded surrogate
// (ED A0..BF xx) is one U+FFFD, and a truncated 3/4-byte prefix may swallow a continuation byte.
fn decode_utf8(src: &[u8]) -> String {
    let cont = |b: u8| b & 0xc0 == 0x80;
    let mut out = String::with_capacity(src.len());
    let (mut sp, sl) = (0, src.len());
    while sp < sl {
        let b1 = src[sp];
        sp += 1;
        if b1 < 0x80 {
            out.push(b1 as char);
        } else if b1 >> 5 == 0b110 && b1 & 0x1e != 0 {
            if sp < sl {
                let b2 = src[sp];
                if cont(b2) {
                    sp += 1;
                    out.push(
                        char::from_u32(u32::from(b1 & 0x1f) << 6 | u32::from(b2 & 0x3f))
                            .unwrap_or(REPL),
                    );
                } else {
                    out.push(REPL);
                }
                continue;
            }
            out.push(REPL);
            break;
        } else if b1 >> 4 == 0b1110 {
            let bad_second = |b2: u8| (b1 == 0xe0 && b2 & 0xe0 == 0x80) || !cont(b2);
            if sp + 1 < sl {
                let (b2, b3) = (src[sp], src[sp + 1]);
                if bad_second(b2) || !cont(b3) {
                    out.push(REPL);
                    sp += usize::from(!bad_second(b2));
                } else {
                    sp += 2;
                    let c = u32::from(b1 & 0x0f) << 12
                        | u32::from(b2 & 0x3f) << 6
                        | u32::from(b3 & 0x3f);
                    out.push(char::from_u32(c).unwrap_or(REPL));
                }
                continue;
            }
            out.push(REPL);
            if sp < sl && bad_second(src[sp]) {
                continue;
            }
            break;
        } else if b1 >> 3 == 0b11110 {
            let bad_second = |b2: u8| {
                b1 > 0xf4
                    || (b1 == 0xf0 && !(0x90..=0xbf).contains(&b2))
                    || (b1 == 0xf4 && b2 & 0xf0 != 0x80)
                    || !cont(b2)
            };
            if sp + 2 < sl {
                let (b2, b3, b4) = (src[sp], src[sp + 1], src[sp + 2]);
                let uc = u32::from(b1 & 0x07) << 18
                    | u32::from(b2 & 0x3f) << 12
                    | u32::from(b3 & 0x3f) << 6
                    | u32::from(b4 & 0x3f);
                if !cont(b2) || !cont(b3) || !cont(b4) || !(0x10000..=0x10ffff).contains(&uc) {
                    out.push(REPL);
                    sp += if bad_second(b2) {
                        0
                    } else if !cont(b3) {
                        1
                    } else {
                        2
                    };
                } else {
                    sp += 3;
                    out.push(char::from_u32(uc).unwrap_or(REPL));
                }
                continue;
            }
            out.push(REPL);
            if sp < sl && bad_second(src[sp]) {
                continue;
            }
            sp += 1;
            if sp < sl && !cont(src[sp]) {
                continue;
            }
            break;
        } else {
            out.push(REPL);
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    Big,
    Little,
}

// sun.nio.cs.UnicodeDecoder: a byte order mark is only looked for (and dropped) at the start;
// a high surrogate not followed by a low one replaces both units with one U+FFFD, and the
// 1-3 bytes left at the end become one U+FFFD.
fn decode_utf16(src: &[u8], detect_bom: bool, order: Order) -> String {
    let unit = |i: usize, order: Order| {
        let pair = [src[i], src[i + 1]];
        match order {
            Order::Big => u16::from_be_bytes(pair),
            Order::Little => u16::from_le_bytes(pair),
        }
    };
    let (mut i, mut order) = (0, order);
    if detect_bom && src.len() >= 2 {
        match unit(0, Order::Big) {
            0xfeff => (i, order) = (2, Order::Big),
            0xfffe => (i, order) = (2, Order::Little),
            _ => {}
        }
    }
    let mut out = String::with_capacity(src.len() / 2);
    while i + 1 < src.len() {
        let c = unit(i, order);
        match c {
            0xd800..=0xdbff => {
                if i + 3 >= src.len() {
                    break;
                }
                let c2 = unit(i + 2, order);
                i += 4;
                out.push(match c2 {
                    0xdc00..=0xdfff => char::from_u32(
                        0x10000 + ((u32::from(c) - 0xd800) << 10) + (u32::from(c2) - 0xdc00),
                    )
                    .unwrap_or(REPL),
                    _ => REPL,
                });
            }
            _ => {
                i += 2;
                out.push(char::from_u32(u32::from(c)).unwrap_or(REPL));
            }
        }
    }
    if i < src.len() {
        out.push(REPL);
    }
    out
}

// sun.nio.cs.UTF_32Coder: a leading byte order mark is dropped unless it contradicts the
// expected order; code points above U+10FFFF become U+FFFD, surrogate code points are kept
// as UTF-16 units (an adjacent high/low pair still forms one character).
fn decode_utf32(src: &[u8], expected: Option<Order>) -> Result<String, Undecodable> {
    let word = |i: usize, order: Order| {
        let quad = [src[i], src[i + 1], src[i + 2], src[i + 3]];
        match order {
            Order::Big => u32::from_be_bytes(quad),
            Order::Little => u32::from_le_bytes(quad),
        }
    };
    let (mut i, mut order) = (0, expected.unwrap_or(Order::Big));
    if src.len() >= 4 {
        match word(0, Order::Big) {
            0xfeff if expected != Some(Order::Little) => (i, order) = (4, Order::Big),
            0xfffe_0000 if expected != Some(Order::Big) => (i, order) = (4, Order::Little),
            _ => {}
        }
    }
    let mut units = Vec::with_capacity(src.len() / 2);
    while i + 3 < src.len() {
        let cp = word(i, order);
        i += 4;
        match cp {
            0..=0xffff => units.push(cp as u16),
            _ => units.extend(
                char::from_u32(cp)
                    .unwrap_or(REPL)
                    .encode_utf16(&mut [0; 2])
                    .iter(),
            ),
        }
    }
    if i < src.len() {
        units.push(REPL as u16);
    }
    String::from_utf16(&units).map_err(|_| Undecodable::LoneSurrogate)
}

// Generated from the JDK 17 `SingleByte` decoders whose lower half is ASCII: bytes 0x80-0xff.
// EBCDIC and other non-ASCII single-byte tables are left out.
const SINGLE_BYTE: &[(&str, &str)] = &[
    (
        "IBM00858",
        "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈ€ÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u{ad}±‗¾¶§÷¸°¨·¹³²■\u{a0}",
    ),
    (
        "IBM437",
        "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}",
    ),
    (
        "IBM775",
        "ĆüéāäģåćłēŖŗīŹÄÅÉæÆōöĢ¢ŚśÖÜø£Ø×¤ĀĪóŻżź”¦©®¬½¼Ł«»░▒▓│┤ĄČĘĖ╣║╗╝ĮŠ┐└┴┬├─┼ŲŪ╚╔╩╦╠═╬Žąčęėįšųūž┘┌█▄▌▐▀ÓßŌŃõÕµńĶķĻļņĒŅ’\u{ad}±“¾¶§÷„°∙·¹³²■\u{a0}",
    ),
    (
        "IBM850",
        "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u{ad}±‗¾¶§÷¸°¨·¹³²■\u{a0}",
    ),
    (
        "IBM852",
        "ÇüéâäůćçłëŐőîŹÄĆÉĹĺôöĽľŚśÖÜŤťŁ×čáíóúĄąŽžĘę¬źČş«»░▒▓│┤ÁÂĚŞ╣║╗╝Żż┐└┴┬├─┼Ăă╚╔╩╦╠═╬¤đĐĎËďŇÍÎě┘┌█▄ŢŮ▀ÓßÔŃńňŠšŔÚŕŰýÝţ´\u{ad}˝˛ˇ˘§÷¸°¨˙űŘř■\u{a0}",
    ),
    (
        "IBM855",
        "ђЂѓЃёЁєЄѕЅіІїЇјЈљЉњЊћЋќЌўЎџЏюЮъЪаАбБцЦдДеЕфФгГ«»░▒▓│┤хХиИ╣║╗╝йЙ┐└┴┬├─┼кК╚╔╩╦╠═╬¤лЛмМнНоОп┘┌█▄Пя▀ЯрРсСтТуУжЖвВьЬ№\u{ad}ыЫзЗшШэЭщЩчЧ§■\u{a0}",
    ),
    (
        "IBM857",
        "ÇüéâäàåçêëèïîıÄÅÉæÆôöòûùİÖÜø£ØŞşáíóúñÑĞğ¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ºªÊËÈ\u{fffd}ÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµ\u{fffd}×ÚÛÙìÿ¯´\u{ad}±\u{fffd}¾¶§÷¸°¨·¹³²■\u{a0}",
    ),
    (
        "IBM860",
        "ÇüéâãàÁçêÊèÍÔìÃÂÉÀÈôõòÚùÌÕÜ¢£Ù₧ÓáíóúñÑªº¿Ò¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}",
    ),
    (
        "IBM861",
        "ÇüéâäàåçêëèÐðÞÄÅÉæÆôöþûÝýÖÜø£Ø₧ƒáíóúÁÍÓÚ¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}",
    ),
    (
        "IBM862",
        "אבגדהוזחטיךכלםמןנסעףפץצקרשת¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}",
    ),
    (
        "IBM863",
        "ÇüéâÂà¶çêëèïî‗À§ÉÈÊôËÏûù¤ÔÜ¢£ÙÛƒ¦´óú¨¸³¯Î⌐¬½¼¾«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}",
    ),
    (
        "IBM865",
        "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø₧ƒáíóúñÑªº¿⌐¬½¼¡«¤░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}",
    ),
    (
        "IBM866",
        "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмноп░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀рстуфхцчшщъыьэюяЁёЄєЇїЎў°∙·√№¤■\u{a0}",
    ),
    (
        "IBM868",
        "۰۱۲۳۴۵۶۷۸۹،؛؟ﺁﺍﺎ\u{f8fb}ﺏﺑﭖﭘﺓﺕﺗﭦﭨﺙﺛﺝﺟﭺﭼﺡﺣﺥﺧﺩﮈﺫﺭﮌﺯﮊﺱﺳﺵ«»░▒▓│┤ﺷﺹﺻﺽ╣║╗╝ﺿﻃ┐└┴┬├─┼ﻇﻉ╚╔╩╦╠═╬ﻊﻋﻌﻍﻎﻏﻐﻑﻓﻕ┘┌█▄ﻗﮎ▀ﻛﮒﮔﻝﻟﻠﻡﻣﮞﻥﻧﺅﻭﮦﮨﮩ\u{ad}ﮪﺀﺉﺊﺋﯼﯽﯾﮰﮮﹼﹽ\u{fffd}■\u{a0}",
    ),
    (
        "IBM869",
        "\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}Ά\u{fffd}·¬¦‘’Έ―ΉΊΪΌ\u{fffd}\u{fffd}ΎΫ©Ώ²³ά£έήίϊΐόύΑΒΓΔΕΖΗ½ΘΙ«»░▒▓│┤ΚΛΜΝ╣║╗╝ΞΟ┐└┴┬├─┼ΠΡ╚╔╩╦╠═╬ΣΤΥΦΧΨΩαβγ┘┌█▄δε▀ζηθικλμνξοπρσςτ΄\u{ad}±υφχ§ψ΅°¨ωϋΰώ■\u{a0}",
    ),
    (
        "ISO-8859-13",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}”¢£¤„¦§Ø©Ŗ«¬\u{ad}®Æ°±²³“µ¶·ø¹ŗ»¼½¾æĄĮĀĆÄÅĘĒČÉŹĖĢĶĪĻŠŃŅÓŌÕÖ×ŲŁŚŪÜŻŽßąįāćäåęēčéźėģķīļšńņóōõö÷ųłśūüżž’",
    ),
    (
        "ISO-8859-15",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}¡¢£€¥Š§š©ª«¬\u{ad}®¯°±²³Žµ¶·ž¹º»ŒœŸ¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ",
    ),
    (
        "ISO-8859-16",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}ĄąŁ€„Š§š©Ș«Ź\u{ad}źŻ°±ČłŽ”¶·žčș»ŒœŸżÀÁÂĂÄĆÆÇÈÉÊËÌÍÎÏĐŃÒÓÔŐÖŚŰÙÚÛÜĘȚßàáâăäćæçèéêëìíîïđńòóôőöśűùúûüęțÿ",
    ),
    (
        "ISO-8859-2",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}Ą˘Ł¤ĽŚ§¨ŠŞŤŹ\u{ad}ŽŻ°ą˛ł´ľśˇ¸šşťź˝žżŔÁÂĂÄĹĆÇČÉĘËĚÍÎĎĐŃŇÓÔŐÖ×ŘŮÚŰÜÝŢßŕáâăäĺćçčéęëěíîďđńňóôőö÷řůúűüýţ˙",
    ),
    (
        "ISO-8859-3",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}Ħ˘£¤\u{fffd}Ĥ§¨İŞĞĴ\u{ad}\u{fffd}Ż°ħ²³´µĥ·¸ışğĵ½\u{fffd}żÀÁÂ\u{fffd}ÄĊĈÇÈÉÊËÌÍÎÏ\u{fffd}ÑÒÓÔĠÖ×ĜÙÚÛÜŬŜßàáâ\u{fffd}äċĉçèéêëìíîï\u{fffd}ñòóôġö÷ĝùúûüŭŝ˙",
    ),
    (
        "ISO-8859-4",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}ĄĸŖ¤ĨĻ§¨ŠĒĢŦ\u{ad}Ž¯°ą˛ŗ´ĩļˇ¸šēģŧŊžŋĀÁÂÃÄÅÆĮČÉĘËĖÍÎĪĐŅŌĶÔÕÖ×ØŲÚÛÜŨŪßāáâãäåæįčéęëėíîīđņōķôõö÷øųúûüũū˙",
    ),
    (
        "ISO-8859-5",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}ЁЂЃЄЅІЇЈЉЊЋЌ\u{ad}ЎЏАБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюя№ёђѓєѕіїјљњћќ§ўџ",
    ),
    (
        "ISO-8859-6",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}\u{fffd}\u{fffd}\u{fffd}¤\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}،\u{ad}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}؛\u{fffd}\u{fffd}\u{fffd}؟\u{fffd}ءآأؤإئابةتثجحخدذرزسشصضطظعغ\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}ـفقكلمنهوىي\u{64b}\u{64c}\u{64d}\u{64e}\u{64f}\u{650}\u{651}\u{652}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    ),
    (
        "ISO-8859-7",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}‘’£€₯¦§¨©ͺ«¬\u{ad}\u{fffd}―°±²³΄΅Ά·ΈΉΊ»Ό½ΎΏΐΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡ\u{fffd}ΣΤΥΦΧΨΩΪΫάέήίΰαβγδεζηθικλμνξοπρςστυφχψωϊϋόύώ\u{fffd}",
    ),
    (
        "ISO-8859-8",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}\u{fffd}¢£¤¥¦§¨©×«¬\u{ad}®¯°±²³´µ¶·¸¹÷»¼½¾\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}‗אבגדהוזחטיךכלםמןנסעףפץצקרשת\u{fffd}\u{fffd}\u{200e}\u{200f}\u{fffd}",
    ),
    (
        "ISO-8859-9",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏĞÑÒÓÔÕÖ×ØÙÚÛÜİŞßàáâãäåæçèéêëìíîïğñòóôõö÷øùúûüışÿ",
    ),
    (
        "JIS_X0201",
        "\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}｡｢｣､･ｦｧｨｩｪｫｬｭｮｯｰｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓﾔﾕﾖﾗﾘﾙﾚﾛﾜﾝﾞﾟ\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    ),
    (
        "KOI8-R",
        "─│┌┐└┘├┤┬┴┼▀▄█▌▐░▒▓⌠■∙√≈≤≥\u{a0}⌡°²·÷═║╒ё╓╔╕╖╗╘╙╚╛╜╝╞╟╠╡Ё╢╣╤╥╦╧╨╩╪╫╬©юабцдефгхийклмнопярстужвьызшэщчъЮАБЦДЕФГХИЙКЛМНОПЯРСТУЖВЬЫЗШЭЩЧЪ",
    ),
    (
        "KOI8-U",
        "─│┌┐└┘├┤┬┴┼▀▄█▌▐░▒▓⌠■∙√≈≤≥\u{a0}⌡°²·÷═║╒ёє╔ії╗╘╙╚╛ґ╝╞╟╠╡ЁЄ╣ІЇ╦╧╨╩╪Ґ╬©юабцдефгхийклмнопярстужвьызшэщчъЮАБЦДЕФГХИЙКЛМНОПЯРСТУЖВЬЫЗШЭЩЧЪ",
    ),
    (
        "TIS-620",
        "\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{a0}กขฃคฅฆงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรฤลฦวศษสหฬอฮฯะ\u{e31}าำ\u{e34}\u{e35}\u{e36}\u{e37}\u{e38}\u{e39}\u{e3a}\u{fffd}\u{fffd}\u{fffd}\u{fffd}฿เแโใไๅๆ\u{e47}\u{e48}\u{e49}\u{e4a}\u{e4b}\u{e4c}\u{e4d}\u{e4e}๏๐๑๒๓๔๕๖๗๘๙๚๛\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    ),
    (
        "windows-1250",
        "€\u{fffd}‚\u{fffd}„…†‡\u{fffd}‰Š‹ŚŤŽŹ\u{fffd}‘’“”•–—\u{fffd}™š›śťžź\u{a0}ˇ˘Ł¤Ą¦§¨©Ş«¬\u{ad}®Ż°±˛ł´µ¶·¸ąş»Ľ˝ľżŔÁÂĂÄĹĆÇČÉĘËĚÍÎĎĐŃŇÓÔŐÖ×ŘŮÚŰÜÝŢßŕáâăäĺćçčéęëěíîďđńňóôőö÷řůúűüýţ˙",
    ),
    (
        "windows-1251",
        "ЂЃ‚ѓ„…†‡€‰Љ‹ЊЌЋЏђ‘’“”•–—\u{fffd}™љ›њќћџ\u{a0}ЎўЈ¤Ґ¦§Ё©Є«¬\u{ad}®Ї°±Ііґµ¶·ё№є»јЅѕїАБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюя",
    ),
    (
        "windows-1252",
        "€\u{fffd}‚ƒ„…†‡ˆ‰Š‹Œ\u{fffd}Ž\u{fffd}\u{fffd}‘’“”•–—˜™š›œ\u{fffd}žŸ\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ",
    ),
    (
        "windows-1253",
        "€\u{fffd}‚ƒ„…†‡\u{fffd}‰\u{fffd}‹\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}‘’“”•–—\u{fffd}™\u{fffd}›\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{a0}΅Ά£¤¥¦§¨©\u{fffd}«¬\u{ad}®―°±²³΄µ¶·ΈΉΊ»Ό½ΎΏΐΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡ\u{fffd}ΣΤΥΦΧΨΩΪΫάέήίΰαβγδεζηθικλμνξοπρςστυφχψωϊϋόύώ\u{fffd}",
    ),
    (
        "windows-1254",
        "€\u{fffd}‚ƒ„…†‡ˆ‰Š‹Œ\u{fffd}\u{fffd}\u{fffd}\u{fffd}‘’“”•–—˜™š›œ\u{fffd}\u{fffd}Ÿ\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏĞÑÒÓÔÕÖ×ØÙÚÛÜİŞßàáâãäåæçèéêëìíîïğñòóôõö÷øùúûüışÿ",
    ),
    (
        "windows-1255",
        "€\u{fffd}‚ƒ„…†‡ˆ‰\u{fffd}‹\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}‘’“”•–—˜™\u{fffd}›\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{a0}¡¢£₪¥¦§¨©×«¬\u{ad}®¯°±²³´µ¶·¸¹÷»¼½¾¿\u{5b0}\u{5b1}\u{5b2}\u{5b3}\u{5b4}\u{5b5}\u{5b6}\u{5b7}\u{5b8}\u{5b9}\u{fffd}\u{5bb}\u{5bc}\u{5bd}־\u{5bf}׀\u{5c1}\u{5c2}׃װױײ׳״\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}אבגדהוזחטיךכלםמןנסעףפץצקרשת\u{fffd}\u{fffd}\u{200e}\u{200f}\u{fffd}",
    ),
    (
        "windows-1256",
        "€پ‚ƒ„…†‡ˆ‰ٹ‹Œچژڈگ‘’“”•–—ک™ڑ›œ\u{200c}\u{200d}ں\u{a0}،¢£¤¥¦§¨©ھ«¬\u{ad}®¯°±²³´µ¶·¸¹؛»¼½¾؟ہءآأؤإئابةتثجحخدذرزسشصض×طظعغـفقكàلâمنهوçèéêëىيîï\u{64b}\u{64c}\u{64d}\u{64e}ô\u{64f}\u{650}÷\u{651}ù\u{652}ûü\u{200e}\u{200f}ے",
    ),
    (
        "windows-1257",
        "€\u{fffd}‚\u{fffd}„…†‡\u{fffd}‰\u{fffd}‹\u{fffd}¨ˇ¸\u{fffd}‘’“”•–—\u{fffd}™\u{fffd}›\u{fffd}¯˛\u{fffd}\u{a0}\u{fffd}¢£¤\u{fffd}¦§Ø©Ŗ«¬\u{ad}®Æ°±²³´µ¶·ø¹ŗ»¼½¾æĄĮĀĆÄÅĘĒČÉŹĖĢĶĪĻŠŃŅÓŌÕÖ×ŲŁŚŪÜŻŽßąįāćäåęēčéźėģķīļšńņóōõö÷ųłśūüżž˙",
    ),
    (
        "windows-1258",
        "€\u{fffd}‚ƒ„…†‡ˆ‰\u{fffd}‹Œ\u{fffd}\u{fffd}\u{fffd}\u{fffd}‘’“”•–—˜™\u{fffd}›œ\u{fffd}\u{fffd}Ÿ\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂĂÄÅÆÇÈÉÊË\u{300}ÍÎÏĐÑ\u{309}ÓÔƠÖ×ØÙÚÛÜƯ\u{303}ßàáâăäåæçèéêë\u{301}íîïđñ\u{323}óôơö÷øùúûüư₫ÿ",
    ),
    (
        "x-IBM1006",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}۰۱۲۳۴۵۶۷۸۹،؛\u{ad}؟ﺁﺍﺎ\u{f8fb}ﺏﺑﭖﭘﺓﺕﺗﭦﭨﺙﺛﺝﺟﭺﭼﺡﺣﺥﺧﺩﮈﺫﺭﮌﺯﮊﺱﺳﺵﺷﺹﺻﺽﺿﻃﻇﻉﻊﻋﻌﻍﻎﻏﻐﻑﻓﻕﻗﮎﻛﮒﮔﻝﻟﻠﻡﻣﮞﻥﻧﺅﻭﮦﮨﮩﮪﺀﺉﺊﺋﯼﯽﯾﮰﮮﹼﹽ",
    ),
    (
        "x-IBM1046",
        "ﺈ×÷\u{f8f6}\u{f8f5}\u{f8f4}\u{f8f7}ﹱ\u{88}■│─┐┌└┘ﹹﹻﹽﹿﹷﺊﻰﻳﻲﻎﻏﻐﻶﻸﻺﻼ\u{a0}\u{f8fa}\u{f8f9}\u{f8f8}¤\u{f8fb}ﺋﺑﺗﺛﺟﺣ،\u{ad}ﺧﺳ٠١٢٣٤٥٦٧٨٩ﺷ؛ﺻﺿﻊ؟ﻋﺀﺁﺃﺅﺇﺉﺍﺏﺓﺕﺙﺝﺡﺥﺩﺫﺭﺯﺱﺵﺹﺽﻃﻇﻉﻍﻌﺂﺄﺎﻓـﻑﻕﻙﻝﻡﻥﻫﻭﻯﻱﹰﹲﹴﹶﹸﹺﹼﹾﻗﻛﻟ\u{f8fc}ﻵﻷﻹﻻﻣﻧﻬﻩ\u{fffd}",
    ),
    (
        "x-IBM1098",
        "\u{fffd}\u{fffd}،؛؟\u{64b}ﺁﺂ\u{f8fa}ﺍﺎ\u{f8fb}ﺀﺃﺄ\u{f8f9}ﺅﺋﺏﺑﭖﭘﺕﺗﺙﺛﺝﺟﭺﭼ×ﺡﺣﺥﺧﺩﺫﺭﺯﮊﺱﺳﺵﺷﺹﺻ«»░▒▓│┤ﺽﺿﻁﻃ╣║╗╝¤ﻅ┐└┴┬├─┼ﻇﻉ╚╔╩╦╠═╬\u{fffd}ﻊﻋﻌﻍﻎﻏﻐﻑﻓ┘┌█▄ﻕﻗ▀ﮎﻛﮒﮔﻝﻟﻡﻣﻥﻧﻭﻩﻫﻬﮤﯼ\u{ad}ﯽﯾـ۰۱۲۳۴۵۶۷۸۹■\u{a0}",
    ),
    (
        "x-IBM1124",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}ЁЂҐЄЅІЇЈЉЊЋЌ\u{ad}ЎЏАБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюя№ёђґєѕіїјљњћќ§ўџ",
    ),
    (
        "x-IBM1129",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}¡¢£¤¥¦§œ©ª«¬\u{ad}®¯°±²³Ÿµ¶·Œ¹º»¼½¾¿ÀÁÂĂÄÅÆÇÈÉÊË\u{300}ÍÎÏĐÑ\u{309}ÓÔƠÖ×ØÙÚÛÜƯ\u{303}ßàáâăäåæçèéêë\u{301}íîïđñ\u{323}óôơö÷øùúûüư₫ÿ",
    ),
    (
        "x-IBM737",
        "ΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡΣΤΥΦΧΨΩαβγδεζηθικλμνξοπρσςτυφχψ░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀ωάέήϊίόύϋώΆΈΉΊΌΎΏ±≥≤ΪΫ÷≈°∙·√ⁿ²■\u{a0}",
    ),
    (
        "x-IBM856",
        "אבגדהוזחטיךכלםמןנסעףפץצקרשת\u{fffd}£\u{fffd}×\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}®¬½¼\u{fffd}«»░▒▓│┤\u{fffd}\u{fffd}\u{fffd}©╣║╗╝¢¥┐└┴┬├─┼\u{fffd}\u{fffd}╚╔╩╦╠═╬¤\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}┘┌█▄¦\u{fffd}▀\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}µ\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}‾´\u{ad}±‗¾¶§÷¸°¨•¹³²■\u{a0}",
    ),
    (
        "x-IBM874",
        "€\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{e48}กขฃคฅฆงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรฤลฦวศษสหฬอฮฯะ\u{e31}าำ\u{e34}\u{e35}\u{e36}\u{e37}\u{e38}\u{e39}\u{e3a}\u{e49}\u{e4a}\u{e4b}\u{e4c}฿เแโใไๅๆ\u{e47}\u{e48}\u{e49}\u{e4a}\u{e4b}\u{e4c}\u{e4d}\u{e4e}๏๐๑๒๓๔๕๖๗๘๙๚๛¢¬¦\u{a0}",
    ),
    (
        "x-IBM921",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}”¢£¤„¦§Ø©Ŗ«¬\u{ad}®Æ°±²³“µ¶·ø¹ŗ»¼½¾æĄĮĀĆÄÅĘĒČÉŹĖĢĶĪĻŠŃŅÓŌÕÖ×ŲŁŚŪÜŻŽßąįāćäåęēčéźėģķīļšńņóōõö÷ųłśūüżž’",
    ),
    (
        "x-IBM922",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®‾°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏŠÑÒÓÔÕÖ×ØÙÚÛÜÝŽßàáâãäåæçèéêëìíîïšñòóôõö÷øùúûüýžÿ",
    ),
    (
        "x-iso-8859-11",
        "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}กขฃคฅฆงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรฤลฦวศษสหฬอฮฯะ\u{e31}าำ\u{e34}\u{e35}\u{e36}\u{e37}\u{e38}\u{e39}\u{e3a}\u{fffd}\u{fffd}\u{fffd}\u{fffd}฿เแโใไๅๆ\u{e47}\u{e48}\u{e49}\u{e4a}\u{e4b}\u{e4c}\u{e4d}\u{e4e}๏๐๑๒๓๔๕๖๗๘๙๚๛\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    ),
    (
        "x-MacArabic",
        "Ä\u{a0}ÇÉÑÖÜáàâäں«çéèêëí…îïñó»ôö÷úùûü\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}٪\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}،\u{fffd}\u{fffd}\u{fffd}٠١٢٣٤٥٦٧٨٩\u{fffd}؛\u{fffd}\u{fffd}\u{fffd}؟٭ءآأؤإئابةتثجحخدذرزسشصضطظعغ\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}ـفقكلمنهوىي\u{64b}\u{64c}\u{64d}\u{64e}\u{64f}\u{650}\u{651}\u{652}پٹچەڤگڈڑ\u{fffd}\u{fffd}\u{fffd}ژے",
    ),
    (
        "x-MacCentralEurope",
        "ÄĀāÉĄÖÜáąČäčĆćéŹźĎíďĒēĖóėôöõúĚěü†°Ę£§•¶ß®©™ę¨≠ģĮįĪ≤≥īĶ∂∑łĻļĽľĹĺŅņŃ¬√ńŇ∆«»…\u{a0}ňŐÕőŌ–—“”‘’÷◊ōŔŕŘ‹›řŖŗŠ‚„šŚśÁŤťÍŽžŪÓÔūŮÚůŰűŲųÝýķŻŁżĢˇ",
    ),
    (
        "x-MacCroatian",
        "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®Š™´¨≠ŽØ∞±≤≥∆µ∂∑∏š∫ªºΩžø¿¡¬√ƒ≈Ć«Č…\u{a0}ÀÃÕŒœĐ—“”‘’÷◊\u{f8ff}©⁄¤‹›Æ»–·‚„‰ÂćÁčÈÍÎÏÌÓÔđÒÚÛÙıˆ˜¯πË˚¸Êæˇ",
    ),
    (
        "x-MacCyrillic",
        "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ†°¢£§•¶І®©™Ђђ≠Ѓѓ∞±≤≥іµ∂ЈЄєЇїЉљЊњјЅ¬√ƒ≈∆«»…\u{a0}ЋћЌќѕ–—“”‘’÷„ЎўЏџ№Ёёяабвгдежзийклмнопрстуфхцчшщъыьэю¤",
    ),
    (
        "x-MacGreek",
        "Ä¹²É³ÖÜ΅àâä΄¨çéèêë£™îï•½‰ôö¦\u{ad}ùûü†ΓΔΘΛΞΠß®©ΣΪ§≠°·Α±≤≥¥ΒΕΖΗΙΚΜΦΫΨΩάΝ¬ΟΡ≈Τ«»…\u{a0}ΥΧΆΈœ–―“”‘’÷ΉΊΌΎέήίόΏύαβψδεφγηιξκλμνοπώρστθωςχυζϊϋΐΰ\u{fffd}",
    ),
    (
        "x-MacHebrew",
        "ÄײַÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}₪\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}„\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{5bc}וֹוּ…\u{a0}\u{5b8}\u{5b7}\u{5b5}\u{5b6}\u{5b4}–—“”‘’שׁשׂ\u{5bf}\u{5b0}\u{5b2}\u{5b1}\u{5bb}\u{5b9}\u{fffd}\u{5b3}אבגדהוזחטיךכלםמןנסעףפץצקרשת\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    ),
    (
        "x-MacIceland",
        "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûüÝ°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»…\u{a0}ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄¤ÐðÞþý·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{f8ff}ÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ",
    ),
    (
        "x-MacRoman",
        "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»…\u{a0}ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{f8ff}ÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ",
    ),
    (
        "x-MacRomania",
        "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ĂŞ∞±≤≥¥µ∂∑∏π∫ªºΩăş¿¡¬√ƒ≈∆«»…\u{a0}ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄¤‹›Ţţ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{f8ff}ÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ",
    ),
    (
        "x-MacThai",
        "«»…\u{f88c}\u{f88f}\u{f892}\u{f895}\u{f898}\u{f88b}\u{f88e}\u{f891}\u{f894}\u{f897}“”\u{f899}\u{fffd}•\u{f884}\u{f889}\u{f885}\u{f886}\u{f887}\u{f888}\u{f88a}\u{f88d}\u{f890}\u{f893}\u{f896}‘’\u{fffd}\u{a0}กขฃคฅฆงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรฤลฦวศษสหฬอฮฯะ\u{e31}าำ\u{e34}\u{e35}\u{e36}\u{e37}\u{e38}\u{e39}\u{e3a}\u{feff}\u{200b}–—฿เแโใไๅๆ\u{e47}\u{e48}\u{e49}\u{e4a}\u{e4b}\u{e4c}\u{e4d}™๏๐๑๒๓๔๕๖๗๘๙®©\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    ),
    (
        "x-MacTurkish",
        "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»…\u{a0}ÀÃÕŒœ–—“”‘’÷◊ÿŸĞğİıŞş‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{f8ff}ÒÚÛÙ\u{fffd}ˆ˜¯˘˙˚¸˝˛ˇ",
    ),
    (
        "x-MacUkraine",
        "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ†°Ґ£§•¶І®©™Ђђ≠Ѓѓ∞±≤≥іµґЈЄєЇїЉљЊњјЅ¬√ƒ≈∆«»…\u{a0}ЋћЌќѕ–—“”‘’÷„ЎўЏџ№Ёёяабвгдежзийклмнопрстуфхцчшщъыьэю¤",
    ),
    (
        "x-windows-874",
        "€\u{fffd}\u{fffd}\u{fffd}\u{fffd}…\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}‘’“”•–—\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{a0}กขฃคฅฆงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรฤลฦวศษสหฬอฮฯะ\u{e31}าำ\u{e34}\u{e35}\u{e36}\u{e37}\u{e38}\u{e39}\u{e3a}\u{fffd}\u{fffd}\u{fffd}\u{fffd}฿เแโใไๅๆ\u{e47}\u{e48}\u{e49}\u{e4a}\u{e4b}\u{e4c}\u{e4d}\u{e4e}๏๐๑๒๓๔๕๖๗๘๙๚๛\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    ),
];

const JDK_CHARSETS: &str = "\
Big5 csBig5\n\
Big5-HKSCS Big5_HKSCS big5-hkscs big5hk big5hkscs\n\
CESU-8 CESU8 csCESU-8\n\
EUC-JP Extended_UNIX_Code_Packed_Format_for_Japanese csEUCPkdFmtjapanese euc_jp eucjis eucjp x-euc-jp x-eucjp\n\
EUC-KR 5601 csEUCKR euc_kr euckr ks_c_5601-1987 ksc5601 ksc5601-1987 ksc5601_1987 ksc_5601\n\
GB18030 gb18030-2022\n\
GB2312 EUC_CN euc-cn euccn gb2312 gb2312-1980 gb2312-80 x-EUC-CN\n\
GBK CP936 windows-936\n\
IBM-Thai 838 cp838 ibm-838 ibm838\n\
IBM00858 858 PC-Multilingual-850+euro ccsid00858 cp00858 cp858 ibm-858 ibm858\n\
IBM01140 1140 ccsid01140 cp01140 cp1140 ebcdic-us-037+euro ibm-1140 ibm1140\n\
IBM01141 1141 ccsid01141 cp01141 cp1141 ebcdic-de-273+euro ibm-1141 ibm1141\n\
IBM01142 1142 ccsid01142 cp01142 cp1142 ebcdic-dk-277+euro ebcdic-no-277+euro ibm-1142 ibm1142\n\
IBM01143 1143 ccsid01143 cp01143 cp1143 ebcdic-fi-278+euro ebcdic-se-278+euro ibm-1143 ibm1143\n\
IBM01144 1144 ccsid01144 cp01144 cp1144 ebcdic-it-280+euro ibm-1144 ibm1144\n\
IBM01145 1145 ccsid01145 cp01145 cp1145 ebcdic-es-284+euro ibm-1145 ibm1145\n\
IBM01146 1146 ccsid01146 cp01146 cp1146 ebcdic-gb-285+euro ibm-1146 ibm1146\n\
IBM01147 1147 ccsid01147 cp01147 cp1147 ebcdic-fr-277+euro ibm-1147 ibm1147\n\
IBM01148 1148 ccsid01148 cp01148 cp1148 ebcdic-international-500+euro ibm-1148 ibm1148\n\
IBM01149 1149 ccsid01149 cp01149 cp1149 ebcdic-s-871+euro ibm-1149 ibm1149\n\
IBM037 037 cp037 cpibm37 cs-ebcdic-cp-ca cs-ebcdic-cp-nl cs-ebcdic-cp-us cs-ebcdic-cp-wt csIBM037 ebcdic-cp-ca ebcdic-cp-nl ebcdic-cp-us ebcdic-cp-wt ibm-037 ibm-37 ibm037\n\
IBM1026 1026 cp1026 ibm-1026 ibm1026\n\
IBM1047 1047 cp1047 ibm-1047\n\
IBM273 273 cp273 ibm-273 ibm273\n\
IBM277 277 cp277 ibm-277 ibm277\n\
IBM278 278 cp278 csIBM278 ebcdic-cp-se ebcdic-sv ibm-278 ibm278\n\
IBM280 280 cp280 ibm-280 ibm280\n\
IBM284 284 cp284 cpibm284 csIBM284 ibm-284 ibm284\n\
IBM285 285 cp285 cpibm285 csIBM285 ebcdic-cp-gb ebcdic-gb ibm-285 ibm285\n\
IBM290 290 EBCDIC-JP-kana cp290 csIBM290 ibm-290 ibm290\n\
IBM297 297 cp297 cpibm297 csIBM297 ebcdic-cp-fr ibm-297 ibm297\n\
IBM420 420 cp420 csIBM420 ebcdic-cp-ar1 ibm-420 ibm420\n\
IBM424 424 cp424 csIBM424 ebcdic-cp-he ibm-424 ibm424\n\
IBM437 437 cp437 cspc8codepage437 ibm-437 ibm437 windows-437\n\
IBM500 500 cp500 csIBM500 ebcdic-cp-bh ebcdic-cp-ch ibm-500 ibm500\n\
IBM775 775 cp775 ibm-775 ibm775\n\
IBM850 850 cp850 cspc850multilingual ibm-850 ibm850\n\
IBM852 852 cp852 csPCp852 ibm-852 ibm852\n\
IBM855 855 cp855 cspcp855 ibm-855 ibm855\n\
IBM857 857 cp857 csIBM857 ibm-857 ibm857\n\
IBM860 860 cp860 csIBM860 ibm-860 ibm860\n\
IBM861 861 cp-is cp861 csIBM861 ibm-861 ibm861\n\
IBM862 862 cp862 csIBM862 cspc862latinhebrew ibm-862 ibm862\n\
IBM863 863 cp863 csIBM863 ibm-863 ibm863\n\
IBM864 864 cp864 csIBM864 ibm-864 ibm864\n\
IBM865 865 cp865 csIBM865 ibm-865 ibm865\n\
IBM866 866 cp866 csIBM866 ibm-866 ibm866\n\
IBM868 868 cp-ar cp868 csIBM868 ibm-868 ibm868\n\
IBM869 869 cp-gr cp869 csIBM869 ibm-869 ibm869\n\
IBM870 870 cp870 csIBM870 ebcdic-cp-roece ebcdic-cp-yu ibm-870 ibm870\n\
IBM871 871 cp871 csIBM871 ebcdic-cp-is ibm-871 ibm871\n\
IBM918 918 cp918 ebcdic-cp-ar2 ibm-918\n\
ISO-2022-CN ISO2022CN csISO2022CN\n\
ISO-2022-JP csISO2022JP csjisencoding iso2022jp jis jis_encoding\n\
ISO-2022-JP-2 csISO2022JP2 iso2022jp2\n\
ISO-2022-KR ISO2022KR csISO2022KR\n\
ISO-8859-1 819 8859_1 IBM-819 IBM819 ISO8859-1 ISO8859_1 ISO_8859-1 ISO_8859-1:1987 ISO_8859_1 cp819 csISOLatin1 iso-ir-100 l1 latin1\n\
ISO-8859-13 8859_13 ISO8859-13 iso8859_13 iso_8859-13\n\
ISO-8859-15 8859_15 923 IBM-923 IBM923 ISO-8859-15 ISO8859-15 ISO8859_15 ISO8859_15_FDIS ISO_8859-15 L9 LATIN0 LATIN9 Latin-9 cp923 csISO885915 csISOlatin0 csISOlatin9\n\
ISO-8859-16 ISO8859_16 ISO_8859-16 ISO_8859-16:2001 csISO885916 iso-ir-226 l10 latin10\n\
ISO-8859-2 8859_2 912 ISO8859-2 ISO_8859-2 ISO_8859-2:1987 cp912 csISOLatin2 ibm-912 ibm912 iso-ir-101 iso8859_2 l2 latin2\n\
ISO-8859-3 8859_3 913 ISO8859-3 ISO_8859-3 ISO_8859-3:1988 cp913 csISOLatin3 ibm-913 ibm913 iso-ir-109 iso8859_3 l3 latin3\n\
ISO-8859-4 8859_4 914 ISO_8859-4 ISO_8859-4:1988 cp914 csISOLatin4 ibm-914 ibm914 iso-ir-110 iso8859-4 iso8859_4 l4 latin4\n\
ISO-8859-5 8859_5 915 ISO8859-5 ISO_8859-5 ISO_8859-5:1988 cp915 csISOLatinCyrillic cyrillic ibm-915 ibm915 iso-ir-144 iso8859_5\n\
ISO-8859-6 1089 8859_6 ASMO-708 ECMA-114 ISO8859-6 ISO_8859-6 ISO_8859-6:1987 arabic cp1089 csISOLatinArabic ibm-1089 ibm1089 iso-ir-127 iso8859_6\n\
ISO-8859-7 813 8859_7 ECMA-118 ELOT_928 ISO_8859-7 ISO_8859-7:1987 cp813 csISOLatinGreek greek greek8 ibm-813 ibm813 iso-ir-126 iso8859-7 iso8859_7 sun_eu_greek\n\
ISO-8859-8 8859_8 916 ISO8859-8 ISO_8859-8 ISO_8859-8:1988 cp916 csISOLatinHebrew hebrew ibm-916 ibm916 iso-ir-138 iso8859_8\n\
ISO-8859-9 8859_9 920 ISO8859-9 ISO_8859-9 ISO_8859-9:1989 cp920 csISOLatin5 ibm-920 ibm920 iso-ir-148 iso8859_9 l5 latin5\n\
JIS_X0201 JIS0201 JIS_X0201 X0201 csHalfWidthKatakana\n\
JIS_X0212-1990 JIS0212 csISO159JISX02121990 iso-ir-159 jis_x0212-1990 x0212\n\
KOI8-R cskoi8r koi8 koi8_r\n\
KOI8-U koi8_u\n\
Shift_JIS csShiftJIS ms_kanji shift-jis shift_jis sjis x-sjis\n\
TIS-620 tis620 tis620.2533\n\
US-ASCII 646 ANSI_X3.4-1968 ANSI_X3.4-1986 ASCII IBM367 ISO646-US ISO_646.irv:1991 ascii7 cp367 csASCII default iso-ir-6 iso_646.irv:1983 us\n\
UTF-16 UTF_16 UnicodeBig unicode utf16\n\
UTF-16BE ISO-10646-UCS-2 UTF_16BE UnicodeBigUnmarked X-UTF-16BE\n\
UTF-16LE UTF_16LE UnicodeLittleUnmarked X-UTF-16LE\n\
UTF-32 UTF32 UTF_32\n\
UTF-32BE UTF_32BE X-UTF-32BE\n\
UTF-32LE UTF_32LE X-UTF-32LE\n\
UTF-8 UTF8 unicode-1-1-utf-8\n\
windows-1250 cp1250 cp5346\n\
windows-1251 ansi-1251 cp1251 cp5347\n\
windows-1252 cp1252 cp5348 ibm-1252 ibm1252\n\
windows-1253 cp1253 cp5349\n\
windows-1254 cp1254 cp5350\n\
windows-1255 cp1255\n\
windows-1256 cp1256\n\
windows-1257 cp1257 cp5353\n\
windows-1258 cp1258\n\
windows-31j MS932 csWindows31J windows-932\n\
x-Big5-HKSCS-2001 Big5_HKSCS_2001 big5-hkscs-2001 big5-hkscs:unicode3.0 big5hk-2001 big5hkscs-2001\n\
x-Big5-Solaris Big5_Solaris\n\
x-euc-jp-linux euc-jp-linux euc_jp_linux\n\
x-EUC-TW EUC-TW cns11643 euc_tw euctw\n\
x-eucJP-Open EUC_JP_Solaris eucJP-open\n\
x-IBM1006 1006 cp1006 ibm-1006 ibm1006\n\
x-IBM1025 1025 cp1025 ibm-1025 ibm1025\n\
x-IBM1046 1046 cp1046 ibm-1046 ibm1046\n\
x-IBM1097 1097 cp1097 ibm-1097 ibm1097\n\
x-IBM1098 1098 cp1098 ibm-1098 ibm1098\n\
x-IBM1112 1112 cp1112 ibm-1112 ibm1112\n\
x-IBM1122 1122 cp1122 ibm-1122 ibm1122\n\
x-IBM1123 1123 cp1123 ibm-1123 ibm1123\n\
x-IBM1124 1124 cp1124 ibm-1124 ibm1124\n\
x-IBM1129 1129 cp1129 ibm-1129 ibm1129\n\
x-IBM1166 1166 cp1166 ibm-1166 ibm1166\n\
x-IBM1364 1364 cp1364 ibm-1364 ibm1364\n\
x-IBM1381 1381 cp1381 ibm-1381 ibm1381\n\
x-IBM1383 1383 cp1383 cpeuccn ibm-1383 ibm-euccn ibm1383 ibmeuccn\n\
x-IBM29626C 29626c cp29626c ibm-29626c ibm-eucjp ibm29626c\n\
x-IBM300 300 cp300 ibm-300 ibm300\n\
x-IBM33722 33722 cp33722 ibm-33722 ibm-33722_vascii_vpua ibm-5050 ibm33722\n\
x-IBM737 737 cp737 ibm-737 ibm737\n\
x-IBM833 833 cp833 ibm-833 ibm833\n\
x-IBM834 834 cp834 ibm-834 ibm834\n\
x-IBM856 856 cp856 ibm-856 ibm856\n\
x-IBM874 874 cp874 ibm-874 ibm874\n\
x-IBM875 875 cp875 ibm-875 ibm875\n\
x-IBM921 921 cp921 ibm-921 ibm921\n\
x-IBM922 922 cp922 ibm-922 ibm922\n\
x-IBM930 930 cp930 ibm-930 ibm930\n\
x-IBM933 933 cp933 ibm-933 ibm933\n\
x-IBM935 935 cp935 ibm-935 ibm935\n\
x-IBM937 937 cp937 ibm-937 ibm937\n\
x-IBM939 939 cp939 ibm-939 ibm939\n\
x-IBM942 942 cp942 ibm-942 ibm942\n\
x-IBM942C 932 942C cp932 cp942C ibm-932 ibm-942C ibm932 ibm942C x-ibm932\n\
x-IBM943 943 cp943 ibm-943 ibm943\n\
x-IBM943C 943C cp943C ibm-943C ibm943C\n\
x-IBM948 948 cp948 ibm-948 ibm948\n\
x-IBM949 949 cp949 ibm-949 ibm949\n\
x-IBM949C 949C cp949C ibm-949C ibm949C\n\
x-IBM950 950 cp950 ibm-950 ibm950\n\
x-IBM964 964 cp964 ibm-964 ibm-euctw ibm964\n\
x-IBM970 970 cp970 ibm-970 ibm-eucKR ibm970\n\
x-ISCII91 ISCII91 ST_SEV_358-88 csISO153GOST1976874 iscii iso-ir-153\n\
x-ISO-2022-CN-CNS ISO-2022-CN-CNS ISO2022CN_CNS\n\
x-ISO-2022-CN-GB ISO-2022-CN-GB ISO2022CN_GB\n\
x-iso-8859-11 iso-8859-11 iso8859_11\n\
x-JIS0208 JIS0208 JIS_C6226-1983 JIS_X0208-1983 csISO87JISX0208 iso-ir-87 x0208\n\
x-JISAutoDetect JISAutoDetect\n\
x-Johab johab ksc5601-1992 ksc5601_1992 ms1361\n\
x-MacArabic MacArabic\n\
x-MacCentralEurope MacCentralEurope\n\
x-MacCroatian MacCroatian\n\
x-MacCyrillic MacCyrillic\n\
x-MacDingbat MacDingbat\n\
x-MacGreek MacGreek\n\
x-MacHebrew MacHebrew\n\
x-MacIceland MacIceland\n\
x-MacRoman MacRoman\n\
x-MacRomania MacRomania\n\
x-MacSymbol MacSymbol\n\
x-MacThai MacThai\n\
x-MacTurkish MacTurkish\n\
x-MacUkraine MacUkraine\n\
x-MS932_0213 MS932-0213 MS932:2004 MS932_0213 windows-932-0213 windows-932:2004\n\
x-MS950-HKSCS MS950_HKSCS\n\
x-MS950-HKSCS-XP MS950_HKSCS_XP\n\
x-mswin-936 ms936 ms_936\n\
x-PCK pck\n\
x-SJIS_0213 shift_jis:2004 shift_jis_0213:2004 sjis-0213 sjis:2004 sjis_0213 sjis_0213:2004\n\
x-UTF-16LE-BOM UnicodeLittle\n\
X-UTF-32BE-BOM UTF-32BE-BOM UTF_32BE_BOM\n\
X-UTF-32LE-BOM UTF-32LE-BOM UTF_32LE_BOM\n\
x-windows-50220 cp50220 ms50220\n\
x-windows-50221 cp50221 ms50221\n\
x-windows-874 ms-874 ms874 windows-874\n\
x-windows-949 ms949 ms_949 windows-949 windows949\n\
x-windows-950 ms950 windows-950\n\
x-windows-iso2022jp windows-iso2022jp";

/// Replays of ZAP 2.17's answers recorded by `tests/web/oracle/body-oracle.js`.
#[cfg(test)]
pub(super) mod oracle {
    use super::{Charset, Undecodable};
    use serde::de::DeserializeOwned;
    use std::collections::HashSet;

    pub fn cases<T: DeserializeOwned>(file: &str) -> Vec<T> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/web/oracle");
        let text = std::fs::read_to_string(std::path::Path::new(dir).join(file)).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// Fails with the first differences, each a description of one case.
    pub fn check(file: &str, total: usize, differences: &[String]) {
        assert!(total > 0, "{file}: no cases");
        assert!(
            differences.is_empty(),
            "{file}: {} of {total} cases differ from ZAP:\n{}",
            differences.len(),
            differences[..differences.len().min(5)].join("\n")
        );
    }

    pub fn unhex(h: &str) -> Vec<u8> {
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    pub fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A string as the UTF-16 code units the oracle prints.
    pub fn units(s: &str) -> String {
        let units: Vec<_> = s.encode_utf16().map(|u| format!("{u:x}")).collect();
        units.join(" ")
    }

    #[derive(serde::Deserialize)]
    pub struct Table {
        pub charset: String,
        pub zap: TableAnswer,
    }

    #[derive(serde::Deserialize)]
    pub struct TableAnswer {
        pub decoder: String,
        pub units: String,
    }

    impl Table {
        /// Whether the port must decode this charset: the Unicode decoders and single-byte
        /// tables that leave ASCII as is. Everything else must be `Unimplemented`.
        pub fn implemented(&self) -> bool {
            let ascii = self
                .zap
                .units
                .split(' ')
                .take(128)
                .enumerate()
                .all(|(i, u)| u32::from_str_radix(u, 16) == Ok(i as u32));
            self.zap.decoder.starts_with("sun.nio.cs.UTF_")
                || (ascii
                    && [
                        "SingleByte$Decoder",
                        "US_ASCII$Decoder",
                        "ISO_8859_1$Decoder",
                    ]
                    .map(|d| format!("sun.nio.cs.{d}"))
                    .contains(&self.zap.decoder))
        }
    }

    pub fn unimplemented() -> HashSet<String> {
        cases::<Table>("body-charset-tables.jsonl")
            .into_iter()
            .filter(|t| !t.implemented())
            .map(|t| t.charset)
            .collect()
    }

    /// Whether a decoding gives the string ZAP did, or declines it for a reason that holds.
    pub fn same_text(
        decoded: Result<&str, Undecodable>,
        zap: &str,
        unimplemented: &HashSet<String>,
    ) -> bool {
        match decoded {
            Ok(s) => units(s) == zap,
            Err(Undecodable::LoneSurrogate) => {
                let units: Vec<u16> = (!zap.is_empty())
                    .then(|| zap.split(' ').map(|u| u16::from_str_radix(u, 16).unwrap()))
                    .into_iter()
                    .flatten()
                    .collect();
                char::decode_utf16(units).any(|c| c.is_err())
            }
            Err(Undecodable::Unimplemented(name)) => {
                unimplemented.contains(name) && Charset::for_name(name).is_ok()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::oracle::{Table, cases, check, same_text, unhex, units};
    use super::*;

    // `new String(bytes, cs)` as UTF-16 units, from probe1.js and body-fuzz.js runs.
    fn decoded(cs: &str, h: &str) -> Result<String, Undecodable> {
        Ok(units(&Charset::for_name(cs).unwrap().decode(&unhex(h))?))
    }

    #[derive(serde::Deserialize)]
    struct Name {
        name: String,
        zap: String,
    }

    #[test]
    fn looks_up_every_recorded_name_as_zap() {
        let file = "body-charset-names.jsonl";
        let all: Vec<Name> = cases(file);
        let differences: Vec<_> = all
            .iter()
            .filter_map(|c| {
                let port = match Charset::for_name(&c.name) {
                    Ok(cs) => cs.name(),
                    Err(CharsetError::Illegal) => "IllegalCharsetNameException",
                    Err(CharsetError::Unsupported) => "UnsupportedCharsetException",
                };
                (port != c.zap).then(|| format!("{:?}: zap {} port {port}", c.name, c.zap))
            })
            .collect();
        check(file, all.len(), &differences);
    }

    #[test]
    fn decodes_every_jdk_charset_table_as_zap_or_declines_it() {
        let file = "body-charset-tables.jsonl";
        let all: Vec<Table> = cases(file);
        let bytes: Vec<u8> = (0..=255).collect();
        let differences: Vec<_> = all
            .iter()
            .filter_map(|t| {
                let cs = Charset::for_name(&t.charset);
                let decoded = cs.map(|cs| cs.decode(&bytes));
                let same = match &decoded {
                    Ok(Ok(s)) => t.implemented() && units(s) == t.zap.units,
                    Ok(Err(Undecodable::LoneSurrogate)) => false,
                    Ok(Err(Undecodable::Unimplemented(name))) => {
                        !t.implemented() && *name == t.charset
                    }
                    Err(_) => false,
                };
                (!same).then(|| format!("{} ({}): port {decoded:?}", t.charset, t.zap.decoder))
            })
            .collect();
        check(file, all.len(), &differences);
    }

    #[derive(serde::Deserialize)]
    struct Decode {
        charset: String,
        hex: String,
        zap: String,
    }

    #[test]
    fn decodes_every_recorded_byte_string_as_zap() {
        let file = "body-charset.jsonl";
        let unimplemented = super::oracle::unimplemented();
        let all: Vec<Decode> = cases(file);
        let differences: Vec<_> = all
            .iter()
            .filter_map(|c| {
                let decoded = Charset::for_name(&c.charset)
                    .unwrap()
                    .decode(&unhex(&c.hex));
                (!same_text(decoded.as_deref().map_err(|e| *e), &c.zap, &unimplemented))
                    .then(|| format!("{} {}: zap {:?} port {decoded:?}", c.charset, c.hex, c.zap))
            })
            .collect();
        check(file, all.len(), &differences);
    }

    #[test]
    fn looks_up_names_as_the_jdk() {
        let name = |n| Charset::for_name(n).map(Charset::name);
        for (alias, canonical) in [
            ("utf8", "UTF-8"),
            ("latin1", "ISO-8859-1"),
            ("cp1252", "windows-1252"),
            ("unicode", "UTF-16"),
            ("UnicodeLittle", "x-UTF-16LE-BOM"),
            ("utf-32", "UTF-32"),
            ("shift-jis", "Shift_JIS"),
            ("default", "US-ASCII"),
            ("ISO_646.irv:1991", "US-ASCII"),
            ("cp5348", "windows-1252"),
        ] {
            assert_eq!(name(alias), Ok(canonical), "{alias}");
        }
        for unsupported in ["UTF_8", "foo", "x-user-defined"] {
            assert_eq!(name(unsupported), Err(CharsetError::Unsupported));
        }
        for illegal in ["-x", "a b", "", "f\u{e9}", "utf-8 "] {
            assert_eq!(name(illegal), Err(CharsetError::Illegal));
        }
    }

    #[test]
    fn decodes_utf8_as_jdk17_strings() {
        for (h, units) in [
            ("eda080", "fffd"),
            ("eda041", "fffd 41"),
            ("eda0", "fffd"),
            ("e282", "fffd"),
            ("f09f98", "fffd"),
            ("f4908080", "fffd fffd fffd fffd"),
            ("e08041", "fffd fffd 41"),
            ("e18041", "fffd 41"),
            ("c0af", "fffd fffd"),
            ("f09f41", "fffd 41"),
            ("f09f9841", "fffd 41"),
        ] {
            assert_eq!(decoded("UTF-8", h).unwrap(), units, "{h}");
        }
    }

    #[test]
    fn decodes_utf16_and_utf32_with_byte_order_marks() {
        for (cs, h, units) in [
            ("UTF-16", "feff0041", "41"),
            ("UTF-16BE", "feff0041", "feff 41"),
            ("UTF-16LE", "feff0041", "fffe 4100"),
            ("UTF-16", "fffe4100", "41"),
            ("UTF-16", "0041fffe", "41 fffe"),
            ("UTF-16", "d800004100 42", "fffd 42"),
            ("UTF-16LE", "d80000410042", "d8 4100 4200"),
            ("UTF-16", "d80000", "fffd"),
            ("UTF-16LE", "d80000", "d8 fffd"),
            ("UTF-16", "dc000041", "fffd 41"),
            ("x-UTF-16LE-BOM", "4100", "41"),
            ("x-UTF-16LE-BOM", "feff0041dc000041", "41 fffd 41"),
            ("UTF-32", "0000feff00000041", "41"),
            ("UTF-32", "001100000001f600", "fffd d83d de00"),
            ("UTF-32", "0000d8000000dc000000feff", "d800 dc00 feff"),
            ("UTF-32", "0000004100", "41 fffd"),
            ("UTF-32BE", "fffe000041000000", "fffd fffd"),
            ("UTF-32LE", "0000feff00000041", "fffd fffd"),
            ("UTF-32LE", "fffe000041000000", "41"),
            ("X-UTF-32LE-BOM", "0000feff410000000000d800", "fffd 41 fffd"),
        ] {
            assert_eq!(decoded(cs, &h.replace(' ', "")).unwrap(), units, "{cs} {h}");
        }
        assert_eq!(
            decoded("UTF-32", "0000d800"),
            Err(Undecodable::LoneSurrogate)
        );
    }

    #[test]
    fn decodes_single_byte_tables() {
        assert_eq!(
            decoded("windows-1252", "80818d8f909d9fff").unwrap(),
            "20ac fffd fffd fffd fffd fffd 178 ff"
        );
        assert_eq!(decoded("US-ASCII", "4180ff").unwrap(), "41 fffd fffd");
        assert_eq!(decoded("windows-1251", "e9").unwrap(), "439");
        assert!(SINGLE_BYTE.iter().all(|(_, t)| t.chars().count() == 128));
        assert_eq!(
            decoded("Shift_JIS", "8140"),
            Err(Undecodable::Unimplemented("Shift_JIS"))
        );
        assert_eq!(
            decoded("IBM037", "c1"),
            Err(Undecodable::Unimplemented("IBM037"))
        );
    }
}
