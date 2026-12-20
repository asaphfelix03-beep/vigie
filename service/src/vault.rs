//! Copies de secours, dans un dossier où seul le service peut écrire.
//!
//! Le service ne restaure rien : il n'écrit jamais dans les dossiers de l'utilisateur. C'est
//! l'application, avec les droits de l'utilisateur, qui relit les copies. Un service tout-puissant
//! qui écrirait là où on le lui demande serait une porte d'entrée.

use crate::win;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Au-delà (vidéos), quelques fichiers rempliraient le coffre.
const MAX_FILE: u64 = 200 << 20;
pub const MAX_BYTES: u64 = 20 << 30;
/// Place toujours laissée libre sur le disque.
const RESERVE: u64 = 5 << 30;
const DAY: f64 = 86_400.0;
/// Un fichier supprimé reste récupérable au moins ce temps.
const GONE_KEPT: f64 = 7.0 * DAY;
/// Hors ligne, ou à télécharger à l'ouverture ou à la lecture (OneDrive...).
const CLOUD: u32 = 0x1000 | 0x4_0000 | 0x40_0000;
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
/// FILE_FLAG_OPEN_REPARSE_POINT : ouvrir le lien lui-même, pas sa cible.
const NO_FOLLOW: u32 = 0x0020_0000;

/// (taille, date de modification) : l'état exact qui a été jugé.
pub type Stamp = (u64, u64);

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

pub fn stamp(path: &Path) -> Option<Stamp> {
    let m = fs::metadata(path).ok()?;
    Some((m.len(), m.last_write_time()))
}

pub fn cloud_only(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.file_attributes() & CLOUD != 0)
}

#[derive(Clone, Debug)]
struct Version {
    sha: String,
    size: u64,
    mtime: u64,
    ts: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    Copied,
    UpToDate,
    Changed,
    Frozen,
    Ignored,
    TooBig,
    Full,
    Unreadable,
}

pub struct Vault {
    root: PathBuf,
    /// Dossiers protégés : rien d'autre n'est jamais copié, même à travers un lien.
    sources: Vec<String>,
    versions: HashMap<String, Vec<Version>>,
    gone: HashMap<String, f64>,
    uses: HashMap<String, usize>,
    used: u64,
    max_bytes: u64,
    free: fn(&Path) -> u64,
    journal: File,
    pub frozen: Arc<AtomicBool>,
}

impl Vault {
    pub fn open(root: &Path, sources: &[PathBuf], max_bytes: u64, free: fn(&Path) -> u64) -> io::Result<Self> {
        fs::create_dir_all(root.join("copies"))?;
        let path = root.join("index.jsonl");
        let (versions, gone) = load(&path)?;
        // Réécrit proprement, puis prolongé ligne à ligne : un arrêt brutal ne perd que la dernière ligne.
        let tmp = root.join("index.tmp");
        let mut f = File::create(&tmp)?;
        for (p, vs) in &versions {
            for v in vs {
                writeln!(f, "{}", line(p, v))?;
            }
        }
        for (p, ts) in &gone {
            writeln!(f, "{}", json!({ "op": "parti", "path": p, "ts": ts }))?;
        }
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &path)?;
        let mut uses: HashMap<String, usize> = HashMap::new();
        let mut used = 0;
        for v in versions.values().flatten() {
            let n = uses.entry(v.sha.clone()).or_default();
            *n += 1;
            if *n == 1 {
                used += v.size;
            }
        }
        Ok(Vault {
            root: root.to_path_buf(),
            sources: sources.iter().map(|s| format!(r"{}\", s.to_string_lossy().to_lowercase())).collect(),
            versions,
            gone,
            uses,
            used,
            max_bytes,
            free,
            journal: OpenOptions::new().append(true).open(&path)?,
            frozen: Arc::default(),
        })
    }

    /// (fichiers protégés, octets occupés)
    pub fn stats(&self) -> (usize, u64) {
        (self.versions.len(), self.used)
    }

    pub fn has(&self, path: &Path) -> bool {
        path.to_str().is_some_and(|p| self.versions.contains_key(p))
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        self.versions.keys().map(PathBuf::from).collect()
    }

    pub fn up_to_date(&self, path: &Path, state: Stamp) -> bool {
        let last = path.to_str().and_then(|p| self.versions.get(p)).and_then(|v| v.last());
        last.is_some_and(|v| (v.size, v.mtime) == state)
    }

    fn blob(&self, sha: &str) -> PathBuf {
        self.root.join("copies").join(&sha[..2]).join(sha)
    }

    /// Copie la version actuelle, si c'est bien celle qui a été jugée saine (`expect`).
    pub fn add(&mut self, path: &Path, expect: Option<Stamp>) -> Added {
        if self.frozen.load(Ordering::Relaxed) {
            return Added::Frozen;
        }
        self.try_add(path, expect).unwrap_or(Added::Unreadable)
    }

    fn try_add(&mut self, path: &Path, expect: Option<Stamp>) -> io::Result<Added> {
        let Some(name) = path.to_str().map(str::to_owned) else { return Ok(Added::Ignored) };
        let mut src = OpenOptions::new().read(true).custom_flags(NO_FOLLOW).open(path)?;
        let meta = src.metadata()?;
        let state = (meta.len(), meta.last_write_time());
        // Le service peut tout lire : un lien posé par un programme ne doit pas lui faire copier
        // le fichier d'un autre.
        let real = win::final_path(&src)?.to_string_lossy().to_lowercase();
        if meta.file_attributes() & (CLOUD | DIRECTORY | REPARSE) != 0
            || !self.sources.iter().any(|s| real.starts_with(s.as_str()))
        {
            return Ok(Added::Ignored);
        }
        if expect.is_some_and(|e| e != state) {
            return Ok(Added::Changed);
        }
        if self.up_to_date(path, state) {
            if self.gone.remove(&name).is_some() {
                self.log(&json!({ "op": "revenu", "path": name }))?;
            }
            return Ok(Added::UpToDate);
        }
        if state.0 > MAX_FILE {
            return Ok(Added::TooBig);
        }
        if !self.make_room(state.0)? {
            return Ok(Added::Full);
        }
        let tmp = self.root.join("copies").join("tmp");
        let (mut out, mut hash, mut buf, mut total) = (File::create(&tmp)?, Sha256::new(), vec![0; 1 << 18], 0u64);
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            total += n as u64;
        }
        drop(out);
        let after = src.metadata()?;
        if (after.len(), after.last_write_time()) != state || total != state.0 {
            fs::remove_file(&tmp)?;
            return Ok(Added::Changed);
        }
        let sha: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        let blob = self.blob(&sha);
        if blob.exists() {
            fs::remove_file(&tmp)?;
        } else {
            fs::create_dir_all(blob.parent().unwrap_or(&self.root))?;
            fs::rename(&tmp, &blob)?;
        }
        self.record(name, Version { sha, size: state.0, mtime: state.1, ts: now() })?;
        Ok(Added::Copied)
    }

    fn record(&mut self, name: String, v: Version) -> io::Result<()> {
        self.log(&line(&name, &v))?;
        let n = self.uses.entry(v.sha.clone()).or_default();
        *n += 1;
        if *n == 1 {
            self.used += v.size;
        }
        self.gone.remove(&name);
        self.versions.entry(name.clone()).or_default().push(v);
        self.prune(&name)
    }

    fn log(&mut self, v: &Value) -> io::Result<()> {
        writeln!(self.journal, "{v}")
    }

    pub fn mark_gone(&mut self, path: &Path) {
        if let Some(p) = path.to_str().filter(|p| self.versions.contains_key(*p) && !self.gone.contains_key(*p)) {
            let (p, ts) = (p.to_owned(), now());
            let _ = self.log(&json!({ "op": "parti", "path": p, "ts": ts }));
            self.gone.insert(p, ts);
        }
    }

    /// Changement de nom d'un contenu déjà gardé : aucune copie à refaire.
    pub fn renamed(&mut self, from: &Path, to: &Path) {
        let known = from.to_str().and_then(|p| self.versions.get(p)).and_then(|v| v.last()).cloned();
        if let (Some(v), Some(name), false) = (known, to.to_str(), self.frozen.load(Ordering::Relaxed))
            && stamp(to) == Some((v.size, v.mtime))
        {
            let _ = self.record(name.to_owned(), Version { ts: now(), ..v });
        }
        self.mark_gone(from);
    }

    /// Garde les 2 dernières versions, plus la dernière d'avant-hier : une attaque non détectée qui
    /// réécrit plusieurs fois un fichier ne peut pas chasser la bonne.
    fn prune(&mut self, name: &str) -> io::Result<()> {
        let Some(all) = self.versions.get_mut(name) else { return Ok(()) };
        let recent = all.len().saturating_sub(2);
        let old = all.iter().rposition(|v| v.ts < now() - DAY);
        let mut dropped = Vec::new();
        let mut i = 0;
        all.retain(|v| {
            let keep = i >= recent || Some(i) == old;
            if !keep {
                dropped.push(v.clone());
            }
            i += 1;
            keep
        });
        dropped.iter().try_for_each(|v| self.forget(name, v))
    }

    fn forget(&mut self, name: &str, v: &Version) -> io::Result<()> {
        self.log(&json!({ "op": "oublie", "path": name, "ts": v.ts }))?;
        if let Some(n) = self.uses.get_mut(&v.sha) {
            *n -= 1;
            if *n == 0 {
                self.uses.remove(&v.sha);
                self.used -= v.size;
                let _ = fs::remove_file(self.blob(&v.sha));
            }
        }
        Ok(())
    }

    fn room(&self) -> u64 {
        (self.max_bytes.saturating_sub(self.used)).min((self.free)(&self.root).saturating_sub(RESERVE))
    }

    /// Seuls les fichiers supprimés depuis longtemps cèdent leur place.
    fn make_room(&mut self, need: u64) -> io::Result<bool> {
        let limit = now() - GONE_KEPT;
        let mut old: Vec<(f64, String)> =
            self.gone.iter().filter(|g| *g.1 < limit).map(|(p, t)| (*t, p.clone())).collect();
        old.sort_by(|a, b| b.0.total_cmp(&a.0));
        while self.room() < need {
            let Some((_, name)) = old.pop() else { return Ok(false) };
            for v in self.versions.remove(&name).unwrap_or_default() {
                self.forget(&name, &v)?;
            }
            self.gone.remove(&name);
        }
        Ok(true)
    }
}

fn line(path: &str, v: &Version) -> Value {
    json!({ "op": "copie", "path": path, "sha": v.sha, "size": v.size, "mtime": v.mtime, "ts": v.ts })
}

type Index = (HashMap<String, Vec<Version>>, HashMap<String, f64>);

fn load(path: &Path) -> io::Result<Index> {
    let (mut versions, mut gone): Index = Default::default();
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((versions, gone)),
        Err(e) => return Err(e),
    };
    for l in BufReader::new(file).split(b'\n') {
        // La dernière ligne peut être coupée par un arrêt brutal.
        let Ok(v) = serde_json::from_slice::<Value>(&l?) else { continue };
        let (Some(op), Some(p)) = (v["op"].as_str(), v["path"].as_str().map(str::to_owned)) else { continue };
        let ts = v["ts"].as_f64().unwrap_or(0.0);
        match op {
            "copie" => {
                let sha = v["sha"].as_str().filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
                let (Some(sha), Some(size), Some(mtime)) = (sha, v["size"].as_u64(), v["mtime"].as_u64()) else {
                    continue;
                };
                gone.remove(&p);
                versions.entry(p).or_default().push(Version { sha: sha.to_owned(), size, mtime, ts });
            }
            "oublie" => {
                if let Some(all) = versions.get_mut(&p) {
                    all.retain(|x| x.ts != ts);
                    if all.is_empty() {
                        versions.remove(&p);
                        gone.remove(&p);
                    }
                }
            }
            "parti" => {
                gone.insert(p, ts);
            }
            "revenu" => {
                gone.remove(&p);
            }
            _ => {}
        }
    }
    Ok((versions, gone))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("vigie-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("docs")).unwrap();
        let root = win::plain(&root.canonicalize().unwrap());
        (root.join("docs"), root.join("coffre"))
    }

    fn open(docs: &Path, vault: &Path, max: u64) -> Vault {
        Vault::open(vault, &[docs.to_path_buf()], max, |_| u64::MAX).unwrap()
    }

    #[test]
    fn keeps_good_versions_across_restarts() {
        let (docs, vault) = folder("versions");
        let f = docs.join("a.txt");
        let mut v = open(&docs, &vault, MAX_BYTES);
        for i in 0..5 {
            fs::write(&f, format!("version {i}").repeat(i + 1)).unwrap();
            assert_eq!(v.add(&f, stamp(&f)), Added::Copied);
            assert_eq!(v.add(&f, None), Added::UpToDate);
        }
        assert_eq!(v.versions.values().next().unwrap().len(), 2);
        fs::write(&f, "autre").unwrap();
        assert_eq!(v.add(&f, Some((1, 1))), Added::Changed);
        let g = docs.join("b.txt");
        fs::write(&g, "b").unwrap();
        v.add(&g, None);
        fs::rename(&g, docs.join("c.txt")).unwrap();
        v.renamed(&g, &docs.join("c.txt"));
        let (stats, used) = (v.stats(), v.used);
        drop(v);
        // Ligne coupée par un arrêt brutal
        OpenOptions::new().append(true).open(vault.join("index.jsonl")).unwrap().write_all(b"{\"op\":\"co").unwrap();
        let v = open(&docs, &vault, MAX_BYTES);
        assert_eq!((v.stats(), v.used), (stats, used));
        assert_eq!(v.gone.len(), 1);
        for x in v.versions.values().flatten() {
            assert_eq!(fs::metadata(v.blob(&x.sha)).unwrap().len(), x.size);
        }
        v.frozen.store(true, Ordering::Relaxed);
        let mut v = v;
        assert_eq!(v.add(&f, None), Added::Frozen);
        fs::remove_dir_all(docs.parent().unwrap()).unwrap();
    }

    #[test]
    fn never_copies_outside_protected_folders() {
        let (docs, vault) = folder("liens");
        let secret = docs.parent().unwrap().join("secret");
        fs::create_dir(&secret).unwrap();
        fs::write(secret.join("mot-de-passe.txt"), "x").unwrap();
        // Une jonction se crée sans aucun droit particulier.
        let link = docs.join("lien");
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&secret).output();
        assert!(made.unwrap().status.success());
        let mut v = open(&docs, &vault, MAX_BYTES);
        assert_eq!(v.add(&link.join("mot-de-passe.txt"), None), Added::Ignored);
        assert_eq!(v.stats(), (0, 0));
        fs::remove_dir(&link).unwrap();
        fs::remove_dir_all(docs.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_full_vault_never_drops_living_files() {
        let (docs, vault) = folder("plein");
        let mut v = open(&docs, &vault, 100);
        for (n, expected) in [("a", Added::Copied), ("b", Added::Full)] {
            fs::write(docs.join(n), n.repeat(80)).unwrap();
            assert_eq!(v.add(&docs.join(n), None), expected);
        }
        v.mark_gone(&docs.join("a"));
        assert_eq!(v.add(&docs.join("b"), None), Added::Full); // supprimé trop récemment
        v.gone.values_mut().for_each(|t| *t -= 8.0 * DAY);
        assert_eq!(v.add(&docs.join("b"), None), Added::Copied);
        assert_eq!(v.stats(), (1, 80));
        fs::remove_dir_all(docs.parent().unwrap()).unwrap();
    }
}
