//! Reconnaissance du format réel d'un fichier et du format annoncé par son extension.

use crate::stats;
use std::path::Path;

macro_rules! formats {
    ($($id:ident $name:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Format { $($id),+ }
        impl Format {
            pub fn name(self) -> &'static str {
                match self { $(Format::$id => $name),+ }
            }
        }
    };
}

formats! {
    Zip "zip", Gzip "gzip", SevenZip "7z", Bzip2 "bzip2", Xz "xz", Zstd "zstd", Rar "rar", Png "png",
    Jpeg "jpeg", Gif "gif", Webp "webp", Mp4 "mp4", Mp3 "mp3", Pdf "pdf", Ole "ole", Rtf "rtf",
    Sqlite "sqlite", Pe "pe", Elf "elf", Bmp "bmp", Riff "riff", Matroska "matroska", Ogg "ogg",
    Flac "flac", Asf "asf", Cab "cab", Swf "swf", Woff "woff", Woff2 "woff2", Tiff "tiff", Psd "psd",
    Biff "biff", Keepass "keepass", Tar "tar", Zlib "zlib", MsDelta "msdelta", Text "text", Unknown "unknown",
}

use Format::*;

const SIGNATURES: &[(Format, usize, &[u8])] = &[
    (Tar, 257, b"ustar"), // en premier : un nom de fichier commençant par « BM » n'est pas un BMP
    (Zip, 0, b"PK\x03\x04"),
    (Zip, 0, b"PK\x05\x06"),
    (Gzip, 0, b"\x1f\x8b\x08"),
    (SevenZip, 0, b"7z\xbc\xaf\x27\x1c"),
    (Bzip2, 0, b"BZh"),
    (Xz, 0, b"\xfd7zXZ\x00"),
    (Zstd, 0, b"\x28\xb5\x2f\xfd"),
    (Rar, 0, b"Rar!\x1a\x07"),
    (Png, 0, b"\x89PNG\r\n\x1a\n"),
    (Jpeg, 0, b"\xff\xd8\xff"),
    (Gif, 0, b"GIF8"),
    (Webp, 8, b"WEBP"),
    (Mp4, 4, b"ftyp"),
    (Mp3, 0, b"ID3"),
    (Pdf, 0, b"%PDF-"),
    (Ole, 0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    (Rtf, 0, b"{\\rtf"),
    (Sqlite, 0, b"SQLite format 3\x00"),
    (Pe, 0, b"MZ"),
    (Elf, 0, b"\x7fELF"),
    (Bmp, 0, b"BM"),
    (Mp3, 0, b"\xff\xfb"),
    (Mp3, 0, b"\xff\xf3"),
    (Mp4, 4, b"moov"),
    (Mp4, 4, b"mdat"),
    (Mp4, 4, b"wide"),
    // Reconnus pour ne pas passer pour des données inconnues, sans contrôle de structure.
    (Riff, 0, b"RIFF"),
    (Matroska, 0, b"\x1a\x45\xdf\xa3"),
    (Ogg, 0, b"OggS"),
    (Flac, 0, b"fLaC"),
    (Asf, 0, b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"),
    (Cab, 0, b"MSCF"),
    (Swf, 0, b"CWS"),
    (Woff, 0, b"wOFF"),
    (Woff2, 0, b"wOF2"),
    (Tiff, 0, b"II*\x00"),
    (Tiff, 0, b"MM\x00*"),
    (Psd, 0, b"8BPS"),
    // Excel 2 à 5, avant le format OLE
    (Biff, 0, b"\x09\x00\x04\x00"),
    (Biff, 0, b"\x09\x02\x06\x00"),
    (Biff, 0, b"\x09\x04\x06\x00"),
    (Biff, 0, b"\x09\x08\x08\x00"),
    (Biff, 0, b"\x09\x08\x10\x00"),
    (Keepass, 0, b"\x03\xd9\xa2\x9a"),
    (MsDelta, 4, b"PA30"), // correctif différentiel de Windows (WinSxS), compressé
];

pub fn is_utf16(head: &[u8]) -> bool {
    head.starts_with(b"\xff\xfe") || head.starts_with(b"\xfe\xff")
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Flux zlib brut : en-tête valide, et le début se décompresse sans erreur.
fn is_zlib(head: &[u8]) -> bool {
    if head.len() < 2 || head[0] != 0x78 || (u16::from(head[0]) << 8 | u16::from(head[1])) % 31 != 0 {
        return false;
    }
    let input = &head[..head.len().min(4096)];
    let (mut d, mut out) = (flate2::Decompress::new(true), vec![0u8; 64 * 1024]);
    loop {
        let (i, o) = (d.total_in(), d.total_out());
        match d.decompress(&input[i as usize..], &mut out, flate2::FlushDecompress::None) {
            Err(_) => return false,
            Ok(flate2::Status::StreamEnd) => return true,
            Ok(_) if (d.total_in(), d.total_out()) == (i, o) => return true,
            Ok(_) => {}
        }
    }
}

pub fn detect(head: &[u8]) -> Format {
    for &(f, at, sig) in SIGNATURES {
        if head.get(at..).is_some_and(|h| h.starts_with(sig)) {
            return f;
        }
    }
    if is_zlib(head) {
        return Zlib;
    }
    if is_utf16(head) {
        return Text;
    }
    // La norme PDF tolère un préfixe.
    if contains(&head[..head.len().min(1024)], b"%PDF-") {
        return Pdf;
    }
    if !head.is_empty() && stats::ratio(&head[..head.len().min(4096)], stats::printable) >= 0.95 {
        return Text;
    }
    Unknown
}

impl Format {
    pub fn from_ext(ext: &str) -> Option<Format> {
        Some(match ext {
            "txt" | "csv" | "tsv" | "json" | "xml" | "html" | "htm" | "md" | "log" | "ini" | "cfg" | "conf"
            | "yaml" | "yml" | "py" | "js" | "c" | "h" | "cpp" | "java" | "cs" | "go" | "rs" | "sql" | "ps1"
            | "bat" | "sh" | "tex" | "rst" | "svg" => Text,
            "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "zip" | "jar" | "apk" | "epub" => Zip,
            "gz" | "tgz" => Gzip,
            "7z" => SevenZip,
            "bz2" => Bzip2,
            "xz" => Xz,
            "zst" => Zstd,
            "rar" => Rar,
            "png" => Png,
            "jpg" | "jpeg" => Jpeg,
            "gif" => Gif,
            "webp" => Webp,
            "mp4" | "m4a" | "mov" => Mp4,
            "mp3" => Mp3,
            "pdf" => Pdf,
            "doc" | "xls" | "ppt" | "msg" => Ole,
            "rtf" => Rtf,
            "sqlite" | "sqlite3" => Sqlite,
            "exe" | "dll" | "sys" => Pe,
            "bmp" => Bmp,
            _ => return None,
        })
    }

    pub fn is_archive(self) -> bool {
        matches!(self, Zip | Gzip | Zlib | SevenZip | Bzip2 | Xz | Zstd | Rar)
    }

    /// Une structure vérifiée suffit à expliquer des blocs très compressés.
    pub fn is_container(self) -> bool {
        self.is_archive() || matches!(self, Png | Jpeg | Gif | Webp | Mp4 | Mp3 | Pdf | Ole)
    }

    /// Le contrôle d'intégrité (CRC, chaînage) porte sur la totalité du contenu.
    pub fn is_self_checked(self) -> bool {
        matches!(self, Zip | Gzip | Zlib | Bzip2 | Xz | Png | Gif | Jpeg)
    }

    /// Le contenu n'est jamais statistiquement uniforme : un seul bloc aléatoire trahit un chiffrement.
    pub fn is_never_uniform(self) -> bool {
        matches!(self, Jpeg | Text | Bmp | Sqlite | Rtf)
    }
}

/// Extension en minuscules, sans point ; vide si absente.
pub fn ext_of(path: &Path) -> String {
    path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}
