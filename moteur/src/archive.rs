//! Contenu des archives : CRC, et chiffré caché dans une archive parfaitement valide.

use crate::format::Format;
use crate::source::{Slice, Source};
use std::io::{self, BufRead, BufReader, Read};

/// Au-delà, le contenu décompressé n'est plus vérifié : une « bombe » ne bloque pas l'analyse.
pub const EXPAND_MAX: u64 = 256 << 20;
const INNER_SAMPLE: u64 = 64 * 1024;
const INNER_ENTRIES: usize = 12;
const DIRECTORY_MAX: u64 = 32 << 20;
const XZ_MEMORY_KIB: u32 = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Ok,
    /// Contenu incohérent avec sa somme de contrôle.
    Bad,
    /// Mot de passe, méthode inconnue ou contenu trop volumineux.
    Unverifiable,
}

struct Entry {
    flags: u16,
    method: u16,
    crc: u32,
    packed: u64,
    size: u64,
    at: u64,
    name: Vec<u8>,
}

impl Entry {
    fn locked(&self) -> bool {
        self.flags & 1 != 0
    }
    fn readable(&self) -> bool {
        !self.locked() && matches!(self.method, 0 | 8 | 12)
    }
}

fn le(b: &[u8], at: usize, n: usize) -> Option<u64> {
    Some(b.get(at..at.checked_add(n)?)?.iter().rev().fold(0, |v, &x| (v << 8) | u64::from(x)))
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Répertoire central d'un ZIP. `None` : ZIP64, non pris en charge.
fn directory(src: &Source, tail: &[u8]) -> io::Result<Option<Vec<Entry>>> {
    let end = tail.windows(4).rposition(|w| w == b"PK\x05\x06").ok_or_else(|| bad("fin de ZIP absente"))?;
    let field = |at, n| le(&tail[end..], at, n).ok_or_else(|| bad("fin de ZIP tronquée"));
    let (count, size, offset) = (field(10, 2)?, field(12, 4)?, field(16, 4)?);
    if count == 0xFFFF || size == 0xFFFF_FFFF || offset == 0xFFFF_FFFF {
        return Ok(None);
    }
    let end_at = src.size - tail.len() as u64 + end as u64;
    // Des octets peuvent précéder l'archive (auto-extractible) : tout est décalé d'autant.
    let prefix = end_at.checked_sub(size + offset).ok_or_else(|| bad("répertoire ZIP hors du fichier"))?;
    if size > DIRECTORY_MAX {
        return Ok(None);
    }
    let dir = src.read_at(prefix + offset, size as usize)?;
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < dir.len() {
        let d = &dir[p..];
        let get = |at, n| le(d, at, n).ok_or_else(|| bad("répertoire ZIP tronqué"));
        if !d.starts_with(b"PK\x01\x02") {
            return Err(bad("répertoire ZIP abîmé"));
        }
        let (n, x, c) = (get(28, 2)? as usize, get(30, 2)? as usize, get(32, 2)? as usize);
        let (packed, full, at) = (get(20, 4)?, get(24, 4)?, get(42, 4)?);
        if [packed, full, at].contains(&0xFFFF_FFFF) {
            return Ok(None);
        }
        out.push(Entry {
            flags: get(8, 2)? as u16,
            method: get(10, 2)? as u16,
            crc: get(16, 4)? as u32,
            packed,
            size: full,
            at: prefix + at,
            name: d.get(46..46 + n).ok_or_else(|| bad("nom tronqué"))?.to_vec(),
        });
        p += 46 + n + x + c;
    }
    Ok(Some(out))
}

/// Contenu décompressé d'une entrée, après contrôle de son en-tête local.
fn open_entry<'a>(src: &'a Source, e: &Entry) -> io::Result<Box<dyn Read + 'a>> {
    let head = src.read_at(e.at, 30 + e.name.len())?;
    let (n, x) = (le(&head, 26, 2), le(&head, 28, 2));
    let (Some(n), Some(x)) = (n, x) else { return Err(bad("en-tête local tronqué")) };
    if !head.starts_with(b"PK\x03\x04") || head.get(30..) != Some(&e.name[..]) {
        return Err(bad("en-tête local abîmé"));
    }
    let raw = src.slice(e.at + 30 + n + x, e.packed);
    Ok(match e.method {
        0 => Box::new(raw),
        8 => Box::new(flate2::bufread::DeflateDecoder::new(raw)),
        _ => Box::new(bzip2::bufread::BzDecoder::new(raw)),
    })
}

/// Erreur : le contenu ne se décompresse pas.
fn entry_check(src: &Source, e: &Entry, budget: &mut u64) -> io::Result<Check> {
    let Ok(reader) = open_entry(src, e) else { return Ok(Check::Bad) };
    let mut reader = reader.take(e.size);
    let (mut crc, mut buf) = (flate2::Crc::new(), vec![0u8; 64 * 1024]);
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(if crc.sum() == e.crc { Check::Ok } else { Check::Bad });
        }
        crc.update(&buf[..n]);
        let Some(left) = budget.checked_sub(n as u64) else { return Ok(Check::Unverifiable) };
        *budget = left;
    }
}

/// CRC de chaque entrée. Erreur : le ZIP lui-même est illisible.
pub fn zip_check(src: &Source, tail: &[u8]) -> io::Result<Check> {
    let Some(entries) = directory(src, tail)? else { return Ok(Check::Unverifiable) };
    let mut budget = EXPAND_MAX;
    let mut all_read = true;
    for e in &entries {
        if !e.readable() {
            all_read = false;
            continue;
        }
        match entry_check(src, e, &mut budget)? {
            Check::Ok => {}
            other => return Ok(other),
        }
    }
    Ok(if all_read { Check::Ok } else { Check::Unverifiable })
}

/// Flux gzip : plusieurs membres possibles, suivis éventuellement de zéros.
struct Gzip<'a> {
    inner: Option<flate2::bufread::GzDecoder<BufReader<Slice<'a>>>>,
}

impl Read for Gzip<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while let Some(mut d) = self.inner.take() {
            let n = d.read(buf)?;
            if n > 0 || buf.is_empty() {
                self.inner = Some(d);
                return Ok(n);
            }
            let mut rest = d.into_inner();
            loop {
                let chunk = rest.fill_buf()?;
                if chunk.is_empty() {
                    return Ok(0);
                }
                let zeros = chunk.iter().take_while(|&&b| b == 0).count();
                let done = zeros < chunk.len();
                rest.consume(zeros);
                if done {
                    break;
                }
            }
            self.inner = Some(flate2::bufread::GzDecoder::new(rest));
        }
        Ok(0)
    }
}

/// Flux bzip2 : plusieurs membres possibles ; ce qui les suit est ignoré, sauf s'il commence par « B »
/// (même règle que `formats.decompressed` côté Python).
struct Bzip2<'a> {
    inner: Option<bzip2::bufread::BzDecoder<BufReader<Slice<'a>>>>,
}

impl Read for Bzip2<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while let Some(mut d) = self.inner.take() {
            let n = d.read(buf)?;
            if n > 0 || buf.is_empty() {
                self.inner = Some(d);
                return Ok(n);
            }
            let mut rest = d.into_inner();
            if rest.fill_buf()?.first() == Some(&b'B') {
                self.inner = Some(bzip2::bufread::BzDecoder::new(rest));
            }
        }
        Ok(0)
    }
}

/// Décompresse un fichier gzip, bzip2 ou xz.
fn stream<'a>(fmt: Format, src: &'a Source, len: u64) -> Option<Box<dyn Read + 'a>> {
    let raw = src.slice(0, len);
    Some(match fmt {
        Format::Gzip => Box::new(Gzip { inner: Some(flate2::bufread::GzDecoder::new(raw)) }),
        Format::Bzip2 => Box::new(Bzip2 { inner: Some(bzip2::bufread::BzDecoder::new(raw)) }),
        Format::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(raw, true, XZ_MEMORY_KIB)),
        Format::Zlib => Box::new(flate2::bufread::ZlibDecoder::new(raw)),
        _ => return None,
    })
}

/// Contrôle d'un flux compressé. En mode rapide, seul le début doit se décompresser sans erreur.
pub fn stream_check(fmt: Format, src: &Source, deep: bool) -> io::Result<Check> {
    let len = if deep { src.size } else { src.size.min(4096) };
    let Some(mut r) = stream(fmt, src, len) else { return Ok(Check::Unverifiable) };
    let (mut total, mut buf) = (0u64, vec![0u8; 64 * 1024]);
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(if deep { Check::Ok } else { Check::Unverifiable }),
            Ok(n) => total += n as u64,
            Err(e) if !deep && e.kind() == io::ErrorKind::UnexpectedEof => return Ok(Check::Unverifiable),
            Err(e) if e.kind() == io::ErrorKind::OutOfMemory => return Ok(Check::Unverifiable),
            Err(e) => return Err(e),
        }
        if total > EXPAND_MAX {
            return Ok(Check::Unverifiable);
        }
    }
}

/// Flux zlib : décompression intégrale, qui vérifie la somme Adler-32 finale. Tronqué : cassé.
/// En mode rapide, seul le début doit se décompresser sans erreur.
pub fn zlib_check(src: &Source, deep: bool) -> io::Result<Check> {
    let len = if deep { src.size } else { src.size.min(4096) };
    let (mut r, mut d, mut out) = (src.slice(0, len), flate2::Decompress::new(true), vec![0u8; 1 << 20]);
    loop {
        let input = r.fill_buf()?;
        let (n, i, o) = (input.len(), d.total_in(), d.total_out());
        let status = d.decompress(input, &mut out, flate2::FlushDecompress::None).map_err(|_| bad("zlib"))?;
        r.consume((d.total_in() - i) as usize);
        if status == flate2::Status::StreamEnd {
            return Ok(if deep { Check::Ok } else { Check::Unverifiable });
        }
        if d.total_out() > EXPAND_MAX {
            return Ok(Check::Unverifiable);
        }
        if n == 0 || (d.total_in(), d.total_out()) == (i, o) {
            return if deep { Err(bad("zlib tronqué")) } else { Ok(Check::Unverifiable) };
        }
    }
}

/// Débuts décompressés des fichiers contenus, et présence d'un mot de passe.
pub fn inner_samples(fmt: Format, src: &Source, tail: &[u8]) -> io::Result<(Vec<Vec<u8>>, bool)> {
    let sample = |r: Box<dyn Read + '_>, limit: u64| -> io::Result<Vec<u8>> {
        let mut v = Vec::new();
        r.take(limit).read_to_end(&mut v)?;
        Ok(v)
    };
    if fmt != Format::Zip {
        return Ok(match stream(fmt, src, src.size) {
            Some(r) => (vec![sample(r, INNER_SAMPLE)?], false),
            None => (Vec::new(), false),
        });
    }
    let Some(entries) = directory(src, tail)? else { return Ok((Vec::new(), false)) };
    let big: Vec<&Entry> = entries.iter().filter(|e| e.size >= 1024).collect();
    let locked = big.iter().any(|e| e.locked());
    let big: Vec<&Entry> = big.into_iter().filter(|e| e.readable()).collect();
    let mut out = Vec::new();
    for e in big.iter().step_by(big.len().div_ceil(INNER_ENTRIES).max(1)) {
        let data = sample(open_entry(src, e)?, INNER_SAMPLE.min(e.size))?;
        let mut crc = flate2::Crc::new();
        crc.update(&data);
        if data.len() as u64 == e.size && crc.sum() != e.crc {
            return Err(bad("CRC"));
        }
        out.push(data);
    }
    Ok((out, locked))
}
