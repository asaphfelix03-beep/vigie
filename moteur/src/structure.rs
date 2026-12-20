//! Contrôles de structure propres à chaque format.
//!
//! Un chiffrement partiel qui épargne l'en-tête et la fin d'un fichier casse ses renvois internes :
//! table des objets d'un PDF, table d'allocation d'un document Office 97-2003, chaîne de blocs d'un
//! GIF... Ces contrôles sont déterministes et n'utilisent aucun seuil d'entropie, sauf pour le texte.
//!
//! Réponses : `Some(true)` cohérent, `Some(false)` cassé, `None` non vérifiable.

use crate::archive::{self, Check};
use crate::format::{self, Format, contains};
use crate::source::Source;
use crate::stats;
use regex::bytes::Regex;
use std::collections::HashSet;
use std::io::{self, Read};
use std::sync::LazyLock;

pub type Tri = Option<bool>;

const DEEP_MAX: u64 = 16 << 20;
const INFLATE_MAX: usize = 4 << 20;
const PDF_STREAMS: usize = 16;
const PDF_STREAM_READ: u64 = 512 * 1024;
const TAR_MEMBERS: usize = 4096;

/// (structure, intégrité profonde) pour le format reconnu par l'en-tête.
pub fn check(fmt: Format, src: &Source, head: &[u8], tail: &[u8], blocks: &[&[u8]], deep: bool) -> (Tri, Tri) {
    match try_check(fmt, src, head, tail, blocks, deep && src.size <= DEEP_MAX) {
        Ok(r) => r,
        // Zone verrouillée, disque retiré... : Windows refuse la lecture, le fichier n'est pas en cause.
        Err(e) if e.raw_os_error().is_some() => (None, None),
        Err(_) => (Some(false), Some(false)),
    }
}

fn try_check(
    fmt: Format,
    src: &Source,
    head: &[u8],
    tail: &[u8],
    blocks: &[&[u8]],
    deep: bool,
) -> io::Result<(Tri, Tri)> {
    let end = |n: usize| &tail[tail.len().saturating_sub(n)..];
    let both = |t: Tri| (t, t);
    let tri = |c: Check| match c {
        Check::Ok => Some(true),
        Check::Bad => Some(false),
        Check::Unverifiable => None,
    };
    Ok(match fmt {
        Format::Zip if !contains(tail, b"PK\x05\x06") => both(Some(false)),
        Format::Zip if deep => match archive::zip_check(src, tail)? {
            Check::Bad => both(Some(false)),
            c => (Some(true), tri(c)),
        },
        Format::Zip => (Some(true), None),
        Format::Gzip | Format::Bzip2 | Format::Xz => (Some(true), tri(archive::stream_check(fmt, src, deep)?)),
        Format::Zlib => (Some(true), tri(archive::zlib_check(src, deep)?)),
        Format::Tar if deep => both(tar_ok(src)?),
        Format::Tar => (Some(tar_header_ok(head)), None),
        Format::Png => (Some(contains(end(64), b"IEND")), if deep { Some(png_ok(src)?) } else { None }),
        Format::Jpeg => (Some(contains(end(64), b"\xff\xd9")), None),
        Format::Gif if deep => both(gif_ok(&src.read_at(0, src.size as usize)?)),
        Format::Ole => both(ole_ok(src)?),
        Format::Pdf => match pdf_ok(src, tail)? {
            None if contains(end(2048), b"%%EOF") => (Some(true), None),
            None => both(Some(false)),
            ok => both(ok),
        },
        Format::Text if !format::is_utf16(head) => both(Some(text_ok(blocks))),
        Format::Sqlite => {
            let page = u16_be(head, 16).unwrap_or(0);
            (Some(page == 1 || (page >= 512 && page.is_power_of_two())), None)
        }
        _ => (None, None),
    })
}

fn u16_be(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Un texte dont un bloc devient binaire ET désordonné est corrompu. Binaire seulement : les vrais
/// fichiers contiennent parfois des tableaux de zéros ou des caractères de contrôle.
fn text_ok(blocks: &[&[u8]]) -> bool {
    !blocks.iter().any(|b| b.len() >= 256 && stats::ratio(b, stats::printable) < 0.9 && stats::entropy(b) > 6.5)
}

/// Champ numérique d'un en-tête tar : jusqu'au premier NUL, sans les espaces autour.
fn tar_field(raw: &[u8]) -> &[u8] {
    let f = &raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())];
    let start = f.iter().position(|&b| b != b' ').unwrap_or(f.len());
    let end = f.iter().rposition(|&b| b != b' ').map_or(start, |e| e + 1);
    &f[start..end]
}

fn octal(f: &[u8]) -> Option<u64> {
    if f.is_empty() || !f.iter().all(|b| (b'0'..=b'7').contains(b)) {
        return None;
    }
    f.iter().try_fold(0u64, |n, &b| n.checked_mul(8)?.checked_add(u64::from(b - b'0')))
}

/// Somme de contrôle d'un en-tête tar : octets non signés, ou signés (vieux outils).
fn tar_header_ok(h: &[u8]) -> bool {
    let (Some(h), Some(stored)) = (h.get(..512), h.get(148..156).and_then(|f| octal(tar_field(f)))) else {
        return false;
    };
    let rest = || h[..148].iter().chain(&h[156..]);
    let unsigned = rest().map(|&b| u64::from(b)).sum::<u64>() + 8 * 32;
    let high = rest().filter(|&&b| b > 127).count() as u64;
    stored == unsigned || stored + 256 * high == unsigned
}

fn tar_size(h: &[u8]) -> Option<u64> {
    let raw = &h[124..136];
    if raw[0] == 0x80 {
        // GNU : taille binaire, gros-boutiste
        return raw[1..].iter().try_fold(0u64, |n, &b| n.checked_mul(256)?.checked_add(u64::from(b)));
    }
    let f = tar_field(raw);
    if f.is_empty() { Some(0) } else { octal(f) }
}

/// Chaque en-tête a sa somme de contrôle : un chiffrement partiel en casse au moins un.
fn tar_ok(src: &Source) -> io::Result<Tri> {
    let mut off = 0u64;
    for _ in 0..TAR_MEMBERS {
        if off >= src.size {
            return Ok(Some(off == src.size));
        }
        let h = src.read_at(off, 512)?;
        if h.len() == 512 && h.iter().all(|&b| b == 0) {
            return Ok(Some(true));
        }
        let Some(n) = (h.len() == 512 && tar_header_ok(&h)).then(|| tar_size(&h)).flatten() else {
            return Ok(Some(false));
        };
        // Liens, dossiers et périphériques n'ont pas de données, comme dans tarfile.
        let data = if b"123456".contains(&h[156]) { Some(0) } else { n.div_ceil(512).checked_mul(512) };
        match data.and_then(|d| off.checked_add(512)?.checked_add(d)) {
            Some(next) => off = next,
            None => return Ok(Some(false)),
        }
    }
    Ok(None)
}

/// CRC de chaque morceau d'un PNG, jusqu'à IEND.
fn png_ok(src: &Source) -> io::Result<bool> {
    let mut r = src.slice(8, src.size.saturating_sub(8));
    let mut buf = Vec::new();
    loop {
        let mut head = [0u8; 8];
        if r.read_exact(&mut head).is_err() {
            return Ok(false);
        }
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        buf.clear();
        (&mut r).take(u64::from(len) + 4).read_to_end(&mut buf)?;
        if buf.len() as u64 != u64::from(len) + 4 {
            return Ok(false);
        }
        let (data, sum) = buf.split_at(len as usize);
        let mut crc = flate2::Crc::new();
        crc.update(&head[4..]);
        crc.update(data);
        if crc.sum().to_be_bytes() != sum {
            return Ok(false);
        }
        if &head[4..] == b"IEND" {
            return Ok(true);
        }
    }
}

/// Suit la chaîne de sous-blocs d'un GIF jusqu'à sa marque de fin.
fn gif_ok(data: &[u8]) -> Tri {
    let table = |flags: u8| if flags & 0x80 != 0 { 3usize << ((flags & 7) + 1) } else { 0 };
    if data.len() < 13 {
        return Some(false);
    }
    let mut pos = 13 + table(data[10]);
    let mut images = false;
    while let Some(&kind) = data.get(pos) {
        match kind {
            0x3B => return Some(true),
            0x21 => pos += 2,
            0x2C if pos + 10 < data.len() => {
                pos += 10 + table(data[pos + 9]) + 1; // descripteur, palette, taille de code LZW
                images = true;
            }
            0 if images => {
                pos += 1; // octets de bourrage tolérés par les lecteurs
                continue;
            }
            _ => return Some(false),
        }
        while let Some(&n) = data.get(pos).filter(|&&n| n != 0) {
            pos += usize::from(n) + 1;
        }
        pos += 1;
    }
    // La chaîne dépasse la fin : fichier tronqué, sauf si la marque de fin est bien là.
    if data.iter().rfind(|&&b| b != 0) == Some(&0x3B) { Some(false) } else { None }
}

/// Table d'allocation et racine d'un document Office 97-2003 (MS-CFB).
fn ole_ok(src: &Source) -> io::Result<Tri> {
    const SPECIAL: u32 = 0xFFFF_FFFA;
    let head = src.read_at(0, 512)?;
    let shift = match head.get(30..32) {
        Some([9, 0]) => 9,
        Some([12, 0]) => 12,
        _ => return Ok(Some(false)),
    };
    let Some(root_id) = u32_le(&head, 48).filter(|_| head.len() == 512) else { return Ok(Some(false)) };
    let sectors = src.size >> shift;
    let read = |i: u32| src.read_at((u64::from(i) + 1) << shift, 1 << shift);
    if u64::from(root_id) >= sectors {
        return Ok(Some(false));
    }
    let root = read(root_id)?;
    if root.len() < 128 || root[66] != 5 {
        return Ok(Some(false)); // la première entrée est toujours la racine
    }
    let mut checked = false;
    for id in (0..109).filter_map(|i| u32_le(&head, 76 + 4 * i)).filter(|&id| id < SPECIAL) {
        if u64::from(id) >= sectors {
            return Ok(Some(false));
        }
        let raw = read(id)?;
        let total = raw.len() / 4;
        let good =
            (0..total).filter_map(|i| u32_le(&raw, 4 * i)).filter(|&v| u64::from(v) <= sectors || v >= SPECIAL).count();
        if total > 0 && (good as f64) / (total as f64) < 0.9 {
            return Ok(Some(false));
        }
        checked = true;
    }
    Ok(checked.then_some(true))
}

// --- PDF ------------------------------------------------------------------------------------

macro_rules! pattern {
    ($name:ident, $re:literal) => {
        static $name: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(concat!("(?-u)", $re)).expect("motif constant, couvert par les tests"));
    };
}
pattern!(STARTXREF, r"startxref\s+(\d{1,12})");
pattern!(XREF_ENTRY, r"(\d{10}) \d{5} n");
pattern!(OBJ, r"^\s*\d+\s+\d+\s+obj");
pattern!(WIDTHS, r"/W\s*\[\s*(\d+)\s+(\d+)\s+(\d+)");
pattern!(PREDICTOR, r"/Predictor\s+(\d+)");
pattern!(FLATE, r"/Filter\s*\[?\s*/FlateDecode\b");
pattern!(PREVIOUS, r"/(?:Prev|XRefStm)\s+(\d{1,12})");

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn number(digits: &[u8]) -> Option<u64> {
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn numbers(re: &Regex, hay: &[u8]) -> Vec<u64> {
    re.captures_iter(hay).filter_map(|c| number(&c[1])).collect()
}

/// Décompresse au plus `INFLATE_MAX` octets. Un flux tronqué n'est pas une erreur ; un flux abîmé, si.
fn inflate(body: &[u8]) -> Result<Vec<u8>, flate2::DecompressError> {
    let mut d = flate2::Decompress::new(true);
    let mut out = Vec::with_capacity(INFLATE_MAX);
    loop {
        let before = (d.total_in(), d.total_out());
        let status = d.decompress_vec(&body[before.0 as usize..], &mut out, flate2::FlushDecompress::None)?;
        let stuck = before == (d.total_in(), d.total_out());
        if stuck || status == flate2::Status::StreamEnd || out.len() == out.capacity() {
            return Ok(out);
        }
    }
}

/// Annule les filtres PNG 0 à 2, les seuls employés en pratique pour les tables PDF.
fn unpredict(raw: &[u8], width: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut prev = vec![0u8; width];
    for line in raw.chunks_exact(width + 1) {
        let mut left = 0u8;
        for (p, &b) in prev.iter_mut().zip(&line[1..]) {
            *p = match line[0] {
                0 => b,
                1 => b.wrapping_add(left),
                2 => b.wrapping_add(*p),
                _ => return None,
            };
            left = *p;
        }
        out.extend_from_slice(&prev);
    }
    Some(out)
}

/// Positions lues dans une table des objets compressée. `Err` : flux abîmé.
fn xref_stream(sec: &[u8]) -> Result<Option<Vec<u64>>, flate2::DecompressError> {
    let Some(start) = find(sec, b"stream") else { return Ok(None) };
    let dic = &sec[..start];
    let Some(w) = WIDTHS.captures(dic) else { return Ok(None) };
    if !contains(dic, b"/FlateDecode") {
        return Ok(None);
    }
    let body = &sec[start + 6..];
    let skip = body.iter().take_while(|b| matches!(b, b'\r' | b'\n')).count();
    let mut raw = inflate(&body[skip..])?;
    let [w0, w1, w2] = [1, 2, 3].map(|i| number(&w[i]).map_or(8, |n| n.min(8) as usize));
    let width = w0 + w1 + w2;
    if width == 0 {
        return Ok(None);
    }
    if PREDICTOR.captures(dic).is_some_and(|c| number(&c[1]).is_none_or(|n| n >= 10)) {
        raw = unpredict(&raw, width).unwrap_or_default();
    }
    if raw.is_empty() {
        return Ok(None);
    }
    let int = |b: &[u8]| b.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x));
    let rows = raw.chunks_exact(width).filter(|r| w0 == 0 || int(&r[..w0]) == 1);
    Ok(Some(rows.map(|r| int(&r[w0..w0 + w1])).collect()))
}

/// Le flux compressé d'un objet se décompresse sans erreur (ou il n'y a rien à vérifier).
fn pdf_stream_ok(src: &Source, start: u64, end: u64) -> io::Result<bool> {
    let raw = src.read_at(start, (end - start).min(PDF_STREAM_READ) as usize)?;
    let Some(at) = find(&raw, b"stream").filter(|&at| OBJ.is_match(&raw) && FLATE.is_match(&raw[..at])) else {
        return Ok(true);
    };
    let body = &raw[at + 6..];
    let body = body.strip_prefix(b"\r\n").unwrap_or_else(|| body.get(1..).unwrap_or_default());
    Ok(inflate(body).is_ok())
}

/// Chaque entrée de la table des objets doit pointer sur « N G obj ».
fn pdf_ok(src: &Source, tail: &[u8]) -> io::Result<Tri> {
    let Some(&first) = numbers(&STARTXREF, tail).last() else { return Ok(None) };
    let (mut todo, mut seen) = (vec![first], HashSet::new());
    let (mut offsets, mut locked) = (Vec::new(), false);
    while let Some(pos) = todo.pop() {
        if seen.len() >= 8 {
            break;
        }
        if pos >= src.size || !seen.insert(pos) {
            continue;
        }
        let sec = src.read_at(pos, 1 << 20)?;
        let blank = sec.iter().take_while(|b| matches!(b, 9..=13 | 32)).count();
        let dic = if sec[blank..].starts_with(b"xref") {
            let end = find(&sec, b"trailer");
            offsets.extend(numbers(&XREF_ENTRY, &sec[..end.unwrap_or(sec.len())]));
            end.map_or(&[][..], |e| &sec[e..sec.len().min(e + 2048)])
        } else if OBJ.is_match(&sec) {
            match xref_stream(&sec) {
                Err(_) => return Ok(Some(false)),
                Ok(None) => continue,
                Ok(Some(found)) => offsets.extend(found),
            }
            &sec[..find(&sec, b"stream").unwrap_or(0)]
        } else {
            continue;
        };
        todo.extend(numbers(&PREVIOUS, dic));
        locked |= contains(dic, b"/Encrypt");
    }
    offsets.retain(|&o| o > 0 && o < src.size);
    offsets.sort_unstable();
    offsets.dedup();
    if offsets.len() < 3 {
        return Ok(None);
    }
    let (mut good, mut picked) = (0u32, 0u32);
    for &o in offsets.iter().step_by((offsets.len() / 96).max(1)) {
        picked += 1;
        good += u32::from(OBJ.is_match(&src.read_at(o, 32)?));
    }
    if !locked && good > 0 {
        // Les plus gros objets portent l'essentiel du contenu : leurs flux doivent se décompresser.
        let ends = offsets[1..].iter().copied().chain([src.size]);
        let mut spans: Vec<(u64, u64)> = offsets.iter().copied().zip(ends).collect();
        spans.sort_by_key(|&(a, b)| std::cmp::Reverse(b - a));
        for &(a, b) in spans.iter().take(PDF_STREAMS) {
            if !pdf_stream_ok(src, a, b)? {
                return Ok(Some(false));
            }
        }
    }
    let ratio = f64::from(good) / f64::from(picked);
    // Table entièrement décalée : défaut courant des vrais PDF, pas un chiffrement partiel.
    Ok(if ratio < 0.1 { None } else { Some(ratio >= 0.95) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_compile() {
        for p in [&STARTXREF, &XREF_ENTRY, &OBJ, &WIDTHS, &PREDICTOR, &FLATE, &PREVIOUS] {
            assert!(!p.is_match(b""));
        }
        assert!(OBJ.is_match(b"\r\n12 0 obj<<"));
    }

    #[test]
    fn unpredict_filters() {
        assert_eq!(unpredict(&[0, 1, 2, 2, 1, 1, 1, 5, 1], 2), Some(vec![1, 2, 2, 3, 5, 6]));
        assert_eq!(unpredict(&[4, 1, 2], 2), None);
    }

    #[test]
    fn gif_chain() {
        let mut g = b"GIF89a\x01\x00\x01\x00\x00\x00\x00".to_vec();
        g.extend(b"\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x4c\x01\x00\x3b");
        assert_eq!(gif_ok(&g), Some(true));
        g[13] = 0x77;
        assert_eq!(gif_ok(&g), Some(false));
        assert_eq!(gif_ok(b"GIF89a"), Some(false));
    }
}
