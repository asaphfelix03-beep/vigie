//! Mesures statistiques sur un bloc d'octets.

/// Un bloc aléatoire de 4 Kio mesure ~7,955 bits/octet. 7,8 laisse une marge.
const HIGH_ENTROPY: f64 = 7.8;
/// χ² à 255 degrés de liberté : 330 ≈ quantile 0,999.
const UNIFORM_CHI2_MAX: f64 = 330.0;

pub fn counts(data: &[u8]) -> [u64; 256] {
    let mut c = [0u64; 256];
    for &b in data {
        c[b as usize] += 1;
    }
    c
}

fn entropy_of(counts: &[u64; 256], len: usize) -> f64 {
    let n = len as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Entropie de Shannon, de 0 à 8 bits par octet.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() { 0.0 } else { entropy_of(&counts(data), data.len()) }
}

/// Entropie d'un bloc, et verdict « indiscernable de l'aléatoire ».
pub fn block(data: &[u8]) -> (f64, bool) {
    if data.is_empty() {
        return (0.0, false);
    }
    let c = counts(data);
    let h = entropy_of(&c, data.len());
    let expected = data.len() as f64 / 256.0;
    let chi2: f64 = c.iter().map(|&x| (x as f64 - expected).powi(2) / expected).sum();
    // L'entropie mesurée baisse mécaniquement sur un bloc court : seuil ajusté à sa longueur.
    let floor = HIGH_ENTROPY.min(7.9 - 184.0 / data.len() as f64);
    (h, h >= floor && chi2 <= UNIFORM_CHI2_MAX && !jpeg_stuffed(data))
}

/// Données d'image JPEG : FF n'y est suivi que de 00 ou d'un marqueur RST. Un bloc aléatoire de
/// 4 Kio viole cette règle une quinzaine de fois.
fn jpeg_stuffed(data: &[u8]) -> bool {
    let bad = data.windows(2).filter(|w| w[0] == 0xFF && !matches!(w[1], 0x00 | 0xFF | 0xD0..=0xD7)).count();
    (bad as f64) * 256.0 / (data.len() as f64) < 0.35
}

/// Caractère de texte (ASCII affichable ou octet plausible en UTF-8).
pub fn printable(b: u8) -> bool {
    matches!(b, 32..=126 | 9 | 10 | 13 | 0x80..=0xBF | 0xC2..=0xF4)
}

pub fn base64(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=' | b'\r' | b'\n')
}

pub fn ratio(data: &[u8], keep: fn(u8) -> bool) -> f64 {
    if data.is_empty() { 0.0 } else { data.iter().filter(|&&b| keep(b)).count() as f64 / data.len() as f64 }
}
