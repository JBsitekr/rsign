//! Property lists: reading untrusted ones, writing XML, and entitlements in DER.
//!
//! The writer produces exactly what zsign's `style_write_plist` does (tabs, key order as inserted,
//! only `&` and `<` escaped, reals without a fraction printed as integers), unless that is not XML or
//! another value. Entitlements and CodeResources are hashed into the signature, so the bytes must match.

use base64::Engine;
use plist::{
    stream::{Event, Reader},
    Dictionary, Value,
};
use std::{borrow::Cow, io::Cursor};

/// Reads an XML or binary plist from an untrusted file.
///
/// Nesting is limited, because a value is dropped (and written) recursively: a file of 100 KB can
/// nest deep enough to overflow the stack, which kills the process. A binary plist can also name
/// the same array many times, level upon level, and so unfold a few hundred bytes into gigabytes.
pub fn read(data: &[u8]) -> Result<Value, String> {
    const DEPTH: usize = 128;
    const TEXT: usize = 256 << 20;
    // XML in an executable may end with a zero, as texts do in C
    let zeros = if data.starts_with(b"bplist") { 0 } else { data.iter().rev().take_while(|b| **b == 0).count() };
    let data = &data[..data.len() - zeros];
    let (mut depth, mut events, mut text) = (0usize, 0usize, 0usize);
    let mut refused = None;
    let events = Reader::new(Cursor::new(data)).map_while(|e| {
        match &e {
            Ok(Event::StartArray(_) | Event::StartDictionary(_)) => depth += 1,
            Ok(Event::EndCollection) => depth = depth.saturating_sub(1),
            Ok(Event::String(s)) => text += s.len(),
            Ok(Event::Data(d)) => text += d.len(),
            _ => {}
        }
        events += 1;
        // every value takes at least a byte in the file unless its container is used twice
        if depth > DEPTH || events > 2 * data.len() || text > TEXT.max(data.len()) {
            refused = Some("plist too deep or too large");
            return None;
        }
        Some(e)
    });
    let v = Value::from_events(events);
    match refused {
        Some(e) => Err(e.into()),
        None => v.map_err(|e| e.to_string()),
    }
}

pub const HEAD: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n";
pub const TAIL: &str = "</plist>\n";

pub fn write(v: &Value) -> Vec<u8> {
    let mut s = String::from(HEAD);
    value(&mut s, v, "");
    s.push_str(TAIL);
    s.into_bytes()
}

pub(crate) fn esc(s: &str) -> Cow<'_, str> {
    if s.contains(['&', '<']) || s.contains("]]>") {
        s.replace('&', "&amp;").replace('<', "&lt;").replace("]]>", "]]&gt;").into()
    } else {
        s.into()
    }
}

pub(crate) fn value(s: &mut String, v: &Value, ind: &str) {
    let inner = format!("{ind}\t");
    match v {
        Value::Dictionary(d) if d.is_empty() => s.push_str(&format!("{ind}<dict/>\n")),
        Value::Dictionary(d) => {
            s.push_str(&format!("{ind}<dict>\n"));
            for (k, val) in d {
                s.push_str(&format!("{inner}<key>{}</key>\n", esc(k)));
                value(s, val, &inner);
            }
            s.push_str(&format!("{ind}</dict>\n"));
        }
        Value::Array(a) if a.is_empty() => s.push_str(&format!("{ind}<array/>\n")),
        Value::Array(a) => {
            s.push_str(&format!("{ind}<array>\n"));
            for val in a {
                value(s, val, &inner);
            }
            s.push_str(&format!("{ind}</array>\n"));
        }
        Value::Data(d) => {
            let b = base64::engine::general_purpose::STANDARD.encode(d);
            s.push_str(&format!("{ind}<data>\n{ind}{b}\n{ind}</data>\n"));
        }
        Value::String(t) => s.push_str(&format!("{ind}<string>{}</string>\n", esc(t))),
        Value::Boolean(b) => s.push_str(&format!("{ind}{}\n", if *b { "<true/>" } else { "<false/>" })),
        Value::Integer(i) => {
            let n = i.as_signed().map(|x| x.to_string()).unwrap_or_else(|| i.as_unsigned().unwrap().to_string());
            s.push_str(&format!("{ind}<integer>{n}</integer>\n"));
        }
        Value::Real(r) => {
            let t = if r.is_infinite() && *r > 0.0 {
                "+infinity".to_string()
            } else if r.floor() == *r {
                (*r as i64).to_string()
            } else {
                format!("{r:.15}")
            };
            // very big and very small ones don't fit
            let same = t.parse().is_ok_and(|n: f64| n == *r || (r.fract() != 0.0 && (n - r).abs() < r.abs() * 1e-9));
            let t = if same { t } else { r.to_string() };
            s.push_str(&format!("{ind}<real>{t}</real>\n"));
        }
        // shortcut: zsign prints dates in local time; entitlements and CodeResources never carry dates
        Value::Date(d) => s.push_str(&format!("{ind}<date>{}</date>\n", d.to_xml_format())),
        _ => s.push_str(&format!("{ind}<integer>0</integer>\n")),
    }
}

/// Entitlements in DER form, as Apple's codesign writes them: a version, then the dictionary with
/// its keys in order. (zsign writes the value of an integer where the byte count belongs, so
/// only 1 comes out right there.)
pub fn entitlements_der(d: &Dictionary) -> Result<Vec<u8>, String> {
    Ok(tagged(0x70, &[&[0x02, 1, 1], &dictionary_der(d)?[..]].concat()))
}

fn dictionary_der(d: &Dictionary) -> Result<Vec<u8>, String> {
    let mut entries: Vec<_> = d.iter().collect();
    entries.sort_unstable_by_key(|e| e.0);
    let mut body = Vec::new();
    for (k, v) in entries {
        let v = der(v).map_err(|e| format!("{k}: {e}"))?;
        body.extend(tagged(0x30, &[tagged(0x0c, k.as_bytes()), v].concat()));
    }
    Ok(tagged(0xb0, &body))
}

/// Err for types that entitlements can't hold (zsign aborts).
fn der(v: &Value) -> Result<Vec<u8>, String> {
    Ok(match v {
        Value::Boolean(b) => vec![0x01, 1, if *b { 0xff } else { 0 }],
        Value::Integer(i) => {
            let n = i.as_signed().map(i128::from).unwrap_or_else(|| i.as_unsigned().unwrap_or(0).into());
            let b = n.to_be_bytes();
            // shortest two's complement: drop leading bytes that only repeat the sign
            let skip = (0..15).take_while(|&k| (b[k] == 0 && b[k + 1] < 0x80) || (b[k] == 0xff && b[k + 1] >= 0x80)).count();
            tagged(0x02, &b[skip..])
        }
        Value::String(t) => tagged(0x0c, t.as_bytes()),
        Value::Array(a) => tagged(0x30, &a.iter().map(der).collect::<Result<Vec<_>, _>>()?.concat()),
        Value::Dictionary(d) => dictionary_der(d)?,
        _ => return Err("entitlements can only hold true/false, integers, strings, arrays and dictionaries".into()),
    })
}

/// A DER value: tag, length, content.
fn tagged(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = vec![tag];
    if n < 128 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let skip = n.leading_zeros() as usize / 8;
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_normal_plists() {
        let mut d = plist::Dictionary::new();
        d.insert("a".into(), Value::Array(vec!["x".into(), 1.into(), true.into()]));
        let v = Value::Dictionary(d);
        assert_eq!(read(&write(&v)).unwrap(), v);
        assert_eq!(read(&[&write(&v)[..], &[0, 0]].concat()).unwrap(), v);
        let mut bin = Vec::new();
        v.to_writer_binary(&mut bin).unwrap();
        assert_eq!(read(&bin).unwrap(), v);
        assert!(read(b"").is_err() && read(b"hello").is_err());
    }

    /// As zsign writes them, but every value stays what it is, and the result is XML.
    #[test]
    fn odd_values() {
        for (n, want) in [(0.5, "0.500000000000000"), (2.0 / 3.0, "0.666666666666667"), (1000.0, "1000"), (-3.0, "-3"), (1e-20, "0.00000000000000000001"), (1.23456789e-10, "0.000000000123456789"), (1e20, "100000000000000000000"), (9223372036854777856.0, "9223372036854778000"), (f64::INFINITY, "+infinity"), (f64::NEG_INFINITY, "-inf")] {
            let xml = String::from_utf8(write(&Value::Real(n))).unwrap();
            assert!(xml.contains(&format!("<real>{want}</real>")), "{n}: {xml}");
        }
        assert_eq!(esc("a]]>b > c & <d>"), "a]]&gt;b > c &amp; &lt;d>");
    }

    #[test]
    fn refuses_deep_nesting() {
        let n = 200_000;
        let xml = format!("<plist version=\"1.0\">{}{}</plist>", "<array>".repeat(n), "</array>".repeat(n));
        assert!(read(xml.as_bytes()).unwrap_err().contains("too deep"));
        let ok = format!("<plist version=\"1.0\">{}{}</plist>", "<array>".repeat(100), "</array>".repeat(100));
        assert!(read(ok.as_bytes()).is_ok());
    }

    #[test]
    fn refuses_unfolding_binary() {
        // 30 arrays, each holding the next one 8 times: 8^30 values from about 400 bytes
        let mut b = b"bplist00".to_vec();
        for i in 0..30u8 {
            b.push(0xa8);
            b.extend_from_slice(&[i + 1; 8]);
        }
        b.push(0x09);
        let table = b.len() as u64;
        for i in 0..31u16 {
            b.extend_from_slice(&(8 + 9 * i).to_be_bytes());
        }
        b.extend_from_slice(&[0, 0, 0, 0, 0, 0, 2, 1]);
        for v in [31u64, 0, table] {
            b.extend_from_slice(&v.to_be_bytes());
        }
        assert!(read(&b).unwrap_err().contains("too large"), "{:?}", read(&b).err());
    }

    #[test]
    fn der_values() {
        let int = |n: i64| der(&Value::Integer(n.into())).unwrap();
        assert_eq!(int(0), [2, 1, 0]);
        assert_eq!(int(1), [2, 1, 1]);
        assert_eq!(int(5), [2, 1, 5]);
        assert_eq!(int(128), [2, 2, 0, 128]);
        assert_eq!(int(-1), [2, 1, 255]);
        assert_eq!(int(-129), [2, 2, 255, 127]);
        assert_eq!(der(&Value::Integer(u64::MAX.into())).unwrap(), [&[2, 9, 0][..], &[255; 8]].concat());
        // lengths of 128 and more take more bytes
        for (n, want) in [(127, &[0x0c, 127][..]), (128, &[0x0c, 0x81, 128]), (255, &[0x0c, 0x81, 255]), (256, &[0x0c, 0x82, 1, 0])] {
            let t = der(&"k".repeat(n).into()).unwrap();
            assert_eq!((&t[..want.len()], t.len()), (want, want.len() + n));
        }
        let mut d = Dictionary::new();
        d.insert("b".into(), Value::Array(vec![false.into(), 5.into()]));
        d.insert("a".into(), true.into());
        #[rustfmt::skip]
        assert_eq!(entitlements_der(&d).unwrap(), [
            0x70, 26, 2, 1, 1, 0xb0, 21,
                0x30, 6, 0x0c, 1, b'a', 1, 1, 0xff,
                0x30, 11, 0x0c, 1, b'b', 0x30, 6, 1, 1, 0, 2, 1, 5,
        ]);
        d.insert("c".into(), Value::Data(vec![1]));
        assert!(entitlements_der(&d).unwrap_err().starts_with("c: "));
    }
}
