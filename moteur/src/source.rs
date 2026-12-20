//! Lecture bornée d'un fichier non fiable, à travers une seule ouverture.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

pub struct Source {
    file: File,
    pub size: u64,
}

impl Source {
    /// Sous Windows, l'ouverture partage lecture, écriture et suppression : elle ne gêne personne.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("pas un fichier ordinaire"));
        }
        Ok(Source { file, size: meta.len() })
    }

    /// Au plus `len` octets à partir de `at` ; moins si la fin du fichier est atteinte.
    pub fn read_at(&self, at: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut f = &self.file;
        f.seek(SeekFrom::Start(at))?;
        let left = usize::try_from(self.size.saturating_sub(at)).unwrap_or(usize::MAX);
        let mut out = Vec::with_capacity(len.min(left));
        f.take(len as u64).read_to_end(&mut out)?;
        Ok(out)
    }

    /// Lecteur limité à la zone `at .. at + len`.
    pub fn slice(&self, at: u64, len: u64) -> io::BufReader<Slice<'_>> {
        io::BufReader::with_capacity(64 * 1024, Slice { src: self, at, left: len })
    }
}

pub struct Slice<'a> {
    src: &'a Source,
    at: u64,
    left: u64,
}

impl Read for Slice<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = buf.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let mut f = &self.src.file;
        f.seek(SeekFrom::Start(self.at))?;
        let n = f.read(&mut buf[..want])?;
        self.at += n as u64;
        self.left -= n as u64;
        Ok(n)
    }
}
