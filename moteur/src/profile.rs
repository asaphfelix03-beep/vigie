//! Empreinte du contenu d'un fichier à un instant donné.

use crate::archive;
use crate::format::{self, Format};
use crate::sampling::{self, BLOCK, N_BLOCKS};
use crate::source::Source;
use crate::stats;
use crate::structure::{self, Tri};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

/// Commentaire ZIP le plus long, plus la marque de fin.
const TAIL: u64 = 65_536 + 22;
/// En dessous, les statistiques d'un bloc sont trop bruitées.
const MIN_BLOCK: usize = 1024;

#[derive(Clone, Debug)]
pub struct Profile {
    pub size: u64,
    pub ext: String,
    pub format: Format,
    pub expected: Option<Format>,
    pub entropy: f64,
    pub min_block_entropy: f64,
    /// Part des blocs indiscernables de l'aléatoire.
    pub uniform: f64,
    pub printable: f64,
    pub base64: f64,
    pub structure: Tri,
    pub deep: Tri,
    /// Part des fichiers d'une archive dont le contenu est aléatoire.
    pub inner_random: f64,
    /// Archive protégée par mot de passe.
    pub inner_locked: bool,
}

impl Profile {
    pub fn known(&self) -> bool {
        self.format != Format::Unknown
    }
}

/// Erreur : fichier illisible (supprimé entre-temps, verrouillé...).
pub fn analyze(path: &Path, deep: bool) -> io::Result<Profile> {
    let src = Source::open(path)?;
    let (sample, cuts, tail) = read_samples(&src)?;
    let blocks: Vec<&[u8]> = cuts.iter().map(|r| &sample[r.clone()]).collect();
    let head = blocks.first().copied().unwrap_or_default();
    let format = format::detect(head);

    let mut measured: Vec<&[u8]> = blocks.iter().copied().filter(|b| b.len() >= MIN_BLOCK).collect();
    if measured.is_empty() {
        measured = blocks.clone();
    }
    let stats: Vec<(f64, bool)> = measured.iter().map(|b| stats::block(b)).collect();
    let uniform = share(stats.iter().map(|s| s.1));

    // Les décodeurs tiers lisent des octets hostiles : une panique vaut « non vérifiable ».
    let (mut structure, mut deep_ok) =
        catch_unwind(AssertUnwindSafe(|| structure::check(format, &src, head, &tail, &blocks, deep)))
            .unwrap_or((None, None));
    if format == Format::Jpeg && uniform > 0.0 {
        (structure, deep_ok) = (Some(false), Some(false)); // données d'image violant l'encodage JPEG
    }
    let (inner_random, inner_locked) = if deep && format.is_archive() {
        catch_unwind(AssertUnwindSafe(|| inspect_archive(format, &src, &tail))).unwrap_or((0.0, false))
    } else {
        (0.0, false)
    };

    let ext = format::ext_of(path);
    Ok(Profile {
        size: src.size,
        expected: Format::from_ext(&ext),
        ext,
        format,
        entropy: stats::entropy(&sample),
        min_block_entropy: stats.iter().map(|s| s.0).reduce(f64::min).unwrap_or(8.0),
        uniform,
        printable: stats::ratio(&sample, stats::printable),
        base64: stats::ratio(&sample, stats::base64),
        structure,
        deep: deep_ok,
        inner_random,
        inner_locked,
    })
}

type Samples = (Vec<u8>, Vec<std::ops::Range<usize>>, Vec<u8>);

/// Blocs lus mis bout à bout, leurs limites, et la fin du fichier.
fn read_samples(src: &Source) -> io::Result<Samples> {
    let full = N_BLOCKS * BLOCK;
    let (mut sample, mut cuts) = (Vec::with_capacity(src.size.min(full) as usize), Vec::new());
    let tail = if src.size <= full {
        sample = src.read_at(0, full as usize)?;
        let step = BLOCK as usize;
        cuts.extend((0..sample.len()).step_by(step).map(|i| i..sample.len().min(i + step)));
        sample[sample.len().saturating_sub(TAIL as usize)..].to_vec()
    } else {
        for at in sampling::offsets(src.size) {
            let block = src.read_at(at, BLOCK as usize)?;
            if !block.is_empty() {
                cuts.push(sample.len()..sample.len() + block.len());
                sample.extend(block);
            }
        }
        src.read_at(src.size - TAIL, TAIL as usize)?
    };
    Ok((sample, cuts, tail))
}

fn share(flags: impl ExactSizeIterator<Item = bool>) -> f64 {
    let n = flags.len();
    if n == 0 { 0.0 } else { flags.filter(|&f| f).count() as f64 / n as f64 }
}

/// Démasque un contenu chiffré rangé dans une archive valide.
fn inspect_archive(format: Format, src: &Source, tail: &[u8]) -> (f64, bool) {
    let Ok((members, locked)) = archive::inner_samples(format, src, tail) else { return (0.0, false) };
    let hits: Vec<bool> = members
        .iter()
        .filter(|m| m.len() >= MIN_BLOCK)
        .map(|m| {
            let blocks: Vec<&[u8]> = m.chunks(BLOCK as usize).filter(|b| b.len() >= MIN_BLOCK).collect();
            format::detect(m) == Format::Unknown && share(blocks.iter().map(|b| stats::block(b).1)) >= 0.8
        })
        .collect();
    (share(hits.into_iter()), locked)
}
