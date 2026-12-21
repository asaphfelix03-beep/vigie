//! Traduit le journal brut de Windows en événements de fichiers, avec le programme responsable.

use crate::guard::Seen;
use crate::sys::{self, Raw};
use crate::{Log, write_line};
use serde_json::json;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32};
use vigie_moteur::engine::{Event, Op};

const CREATE: u16 = 12;
const CLEANUP: u16 = 13;
const CLOSE: u16 = 14;
const WRITE: u16 = 16;
const DELETE: u16 = 26;
const RENAME: u16 = 27;
const CREATE_NEW: u16 = 30;
const IDS: [u16; 7] = [CREATE, CLEANUP, CLOSE, WRITE, DELETE, RENAME, CREATE_NEW];
/// FILEIO | CREATE | WRITE | DELETE_PATH | RENAME_SETLINK_PATH | CREATE_NEW_FILE
const KEYWORDS: u64 = 0x20 | 0x80 | 0x200 | 0x400 | 0x800 | 0x1000;

/// FileRenameInformation et sa variante Ex ; les autres valeurs créent des liens.
const RENAME_CLASSES: [u32; 2] = [10, 65];
const SYSTEM: u32 = 4;
/// Un fichier supprimé à sa fermeture ne laisse pas d'événement de suppression.
const DELETE_ON_CLOSE: u32 = 0x1000;
/// Un programme qui ne referme jamais ses fichiers est jugé quand même, après ce délai.
const OVERDUE_S: f64 = 2.0;
/// Windows recopie son cache sur le disque jusqu'à cette durée après l'écriture.
const CACHE_S: f64 = 60.0;

/// Signale les événements des dossiers surveillés jusqu'à ce que `stop` soit vrai.
pub fn listen(
    roots: &[PathBuf],
    stop: &AtomicBool,
    lost: &AtomicU32,
    log: Option<&Log>,
    emit: &mut dyn FnMut(Seen),
) -> io::Result<()> {
    let mut tracker = Tracker::new(roots, sys::devices(), std::process::id());
    let mut raw_seen = 0u32;
    sys::trace("Vigie-Fichiers", &IDS, KEYWORDS, stop, lost, &mut |raw| {
        // Essai : les premiers événements bruts, pour vérifier ce que Windows envoie vraiment.
        if let Some(l) = log
            && raw_seen < 400
        {
            raw_seen += 1;
            let text = |at: usize| {
                let units: Vec<u16> = raw
                    .data
                    .get(at..)
                    .unwrap_or_default()
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .take_while(|&u| u != 0)
                    .take(200)
                    .collect();
                String::from_utf16_lossy(&units)
            };
            write_line(
                l,
                &json!({ "op": "brut", "id": raw.id, "v": raw.version, "pid": raw.pid,
                                   "n": raw.data.len(), "t32": text(32), "t36": text(36), "t40": text(40) }),
            );
        }
        let late = tracker.overdue(raw.ts);
        late.into_iter().chain(tracker.feed(&raw)).for_each(&mut *emit);
    })
}

struct Open {
    path: PathBuf,
    opener: u32,
    /// Dernier auteur, s'il est constaté, et heure de la première écriture pas encore signalée.
    writer: Option<(u32, bool, f64)>,
    closed: bool,
    doomed: bool,
}

pub struct Tracker {
    /// Dossiers surveillés, en minuscules et terminés par `\`.
    roots: Vec<String>,
    devices: Vec<(String, String)>,
    open: HashMap<u64, Open>,
    /// Noms courts (`DOCUME~1`) déjà traduits.
    short: HashMap<String, PathBuf>,
    /// Dernière écriture constatée de chaque fichier.
    written: HashMap<PathBuf, f64>,
    checked: f64,
    me: u32,
}

impl Tracker {
    pub fn new(roots: &[PathBuf], devices: Vec<(String, String)>, me: u32) -> Self {
        let roots = roots.iter().map(|r| format!(r"{}\", r.to_string_lossy().to_lowercase().trim_end_matches('\\')));
        Tracker {
            roots: roots.collect(),
            devices,
            open: HashMap::new(),
            short: HashMap::new(),
            written: HashMap::new(),
            checked: 0.0,
            me,
        }
    }

    /// Chemin habituel d'un fichier surveillé ; `None` s'il est ailleurs.
    fn watched(&mut self, internal: &str) -> Option<PathBuf> {
        let drive_path = match internal.strip_prefix(r"\??\") {
            Some(p) => p.to_owned(),
            None if internal.as_bytes().get(1) == Some(&b':') => internal.to_owned(),
            None => self.devices.iter().find_map(|(device, drive)| {
                let rest = internal.strip_prefix(device.as_str()).filter(|r| r.starts_with('\\'))?;
                Some(format!("{drive}{rest}"))
            })?,
        };
        let mut path = PathBuf::from(&drive_path);
        // Ouvrir « DOCUME~1 » désigne le même dossier que « Documents » : ce n'est pas un passage secret.
        let is_short = drive_path.split('~').skip(1).any(|s| s.starts_with(|c: char| c.is_ascii_digit()));
        if is_short && let (Some(folder), Some(name)) = (path.parent(), path.file_name()) {
            let key = folder.to_string_lossy().to_lowercase();
            if self.short.len() > 10_000 {
                self.short.clear();
            }
            let long = self
                .short
                .entry(key)
                .or_insert_with(|| folder.canonicalize().map_or_else(|_| folder.to_path_buf(), |p| sys::plain(&p)));
            path = long.join(name);
        }
        let low = path.to_string_lossy().to_lowercase();
        self.roots.iter().any(|r| low.starts_with(r.as_str())).then_some(path)
    }

    /// Fichiers modifiés depuis un moment et toujours pas refermés. À appeler à chaque événement.
    pub fn overdue(&mut self, now: f64) -> Vec<Seen> {
        if now - self.checked < 1.0 {
            return Vec::new();
        }
        self.checked = now;
        self.written.retain(|_, t| now - *t < CACHE_S);
        let late = self.open.values_mut().filter(|o| o.writer.is_some_and(|w| now - w.2 > OVERDUE_S));
        late.filter_map(|o| {
            let (pid, sure, _) = o.writer.take()?;
            Some(Seen { event: event(now, Op::Write, o.path.clone(), pid, None), sure })
        })
        .collect()
    }

    pub fn feed(&mut self, raw: &Raw) -> Option<Seen> {
        if raw.pid == self.me {
            return None;
        }
        let d = raw.data;
        // Avant la version 1, un numéro de fil sur 8 octets précède le fichier.
        let shift = if raw.version == 0 { 8 } else { 0 };
        let event = |op, path: PathBuf, pid, dest| Some(Seen { event: event(raw.ts, op, path, pid, dest), sure: true });
        match raw.id {
            CREATE | CREATE_NEW => {
                let file = u64_at(d, 8 + shift)?;
                // v1 : 2 pointeurs + 4 entiers ; v0 : 3 pointeurs + 3 entiers
                let path = self.watched(&text_at(d, if raw.version == 0 { 36 } else { 32 })?);
                let Some(path) = path else {
                    self.open.remove(&file);
                    return None;
                };
                let options = u32_at(d, if raw.version == 0 { 24 } else { 20 })?;
                let doomed = options & DELETE_ON_CLOSE != 0;
                let fresh = Open { path: path.clone(), opener: raw.pid, writer: None, closed: false, doomed };
                self.open.insert(file, fresh);
                (raw.id == CREATE_NEW).then(|| event(Op::Create, path, raw.pid, None))?
            }
            WRITE => {
                let o = self.open.get_mut(&u64_at(d, 16 + shift)?)?;
                if raw.pid != SYSTEM || o.opener == SYSTEM {
                    self.written.insert(o.path.clone(), raw.ts);
                    let since = o.writer.map_or(raw.ts, |w| w.2);
                    o.writer = Some((raw.pid, true, since));
                    return None;
                }
                // Windows écrit lui-même : recopie d'une écriture déjà constatée, ou fichier « projeté en
                // mémoire ». Dans ce cas l'auteur est probablement celui qui l'a ouvert.
                if self.written.get(&o.path).is_some_and(|t| raw.ts - t < CACHE_S) || o.writer.is_some() {
                    return None;
                }
                if o.closed {
                    self.written.insert(o.path.clone(), raw.ts); // une page après l'autre : un seul signalement
                    return Some(Seen { sure: false, ..event(Op::Write, o.path.clone(), o.opener, None)? });
                }
                o.writer = Some((o.opener, false, raw.ts));
                None
            }
            // Dernière fermeture par le programme : le contenu est complet.
            CLEANUP => {
                let o = self.open.get_mut(&u64_at(d, 8 + shift)?)?;
                o.closed = true;
                if o.doomed {
                    return event(Op::Delete, o.path.clone(), raw.pid, None);
                }
                let Some((pid, sure, _)) = o.writer.take() else {
                    // Aucune écriture visible : une projection en mémoire n'en produit pas, et ne change même pas la
                    // date du fichier. Le gardien vérifiera le contenu ; l'auteur ne serait que déduit.
                    if self.written.get(&o.path).is_some_and(|t| raw.ts - t < CACHE_S) {
                        return None;
                    }
                    return Some(Seen { sure: false, ..event(Op::Read, o.path.clone(), raw.pid, None)? });
                };
                Some(Seen { sure, ..event(Op::Write, o.path.clone(), pid, None)? })
            }
            CLOSE => {
                self.open.remove(&u64_at(d, 8 + shift)?);
                None
            }
            DELETE => {
                let path = self.watched(&text_at(d, 40 + if raw.version == 0 { 4 } else { 0 })?)?;
                event(Op::Delete, path, raw.pid, None)
            }
            RENAME => {
                let class = u32_at(d, if raw.version == 0 { 40 } else { 36 })?;
                let from = self.open.get(&u64_at(d, 8 + shift)?).map(|o| o.path.clone());
                let to = self.target(&text_at(d, 40 + if raw.version == 0 { 4 } else { 0 })?, from.as_deref());
                if !RENAME_CLASSES.contains(&class) || from == to {
                    return None;
                }
                if let (Some(o), Some(to)) = (self.open.get_mut(&u64_at(d, 8 + shift)?), &to) {
                    o.path.clone_from(to);
                }
                match (from, to) {
                    (Some(a), Some(b)) => event(Op::Rename, a, raw.pid, Some(b)),
                    // Sorti des dossiers surveillés : pour l'utilisateur, il a disparu.
                    (Some(a), None) => event(Op::Delete, a, raw.pid, None),
                    // Venu d'ailleurs, peut-être par-dessus un original.
                    (None, Some(b)) => event(Op::Write, b, raw.pid, None),
                    (None, None) => None,
                }
            }
            _ => None,
        }
    }

    /// Destination d'un renommage ; un nom seul désigne le même dossier.
    fn target(&mut self, name: &str, from: Option<&Path>) -> Option<PathBuf> {
        if name.contains('\\') {
            return self.watched(name);
        }
        let folder = from?.parent()?;
        Some(folder.join(name))
    }
}

fn event(ts: f64, op: Op, path: PathBuf, pid: u32, dest: Option<PathBuf>) -> Event {
    Event { ts, op, path, dest, pid: Some(pid), process: None }
}

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..at + 8)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn text_at(d: &[u8], at: usize) -> Option<String> {
    let units = d.get(at..)?.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c));
    Some(String::from_utf16_lossy(&units.take_while(|&u| u != 0).collect::<Vec<_>>()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r"\Device\HarddiskVolume3\Users\Ana\Documents\a.docx";

    fn tracker() -> Tracker {
        let devices = vec![(r"\Device\HarddiskVolume3".into(), "C:".into())];
        Tracker::new(&[PathBuf::from(r"C:\Users\Ana\Documents")], devices, 999)
    }

    fn text(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    fn feed(t: &mut Tracker, id: u16, pid: u32, data: &[u8]) -> Option<(Op, String, u32, Option<String>)> {
        let show = |p: PathBuf| p.to_string_lossy().into_owned();
        let e = t.feed(&Raw { id, version: 1, pid, ts: 1.0, data })?.event;
        Some((e.op, show(e.path), e.pid?, e.dest.map(show)))
    }

    fn create(file: u64, path: &str) -> Vec<u8> {
        create_with(file, path, 0)
    }

    fn create_with(file: u64, path: &str, options: u32) -> Vec<u8> {
        [&[0; 8][..], &file.to_le_bytes(), &[0; 4], &options.to_le_bytes(), &[0; 8], &text(path)].concat()
    }

    fn on(file: u64) -> Vec<u8> {
        [&0u64.to_le_bytes()[..], &file.to_le_bytes(), &[0; 12]].concat()
    }

    fn write(file: u64) -> Vec<u8> {
        [&[0u8; 16][..], &file.to_le_bytes(), &[0; 24]].concat()
    }

    fn moved(file: u64, class: u32, path: &str) -> Vec<u8> {
        [&0u64.to_le_bytes()[..], &file.to_le_bytes(), &[0; 20], &class.to_le_bytes(), &text(path)].concat()
    }

    #[test]
    fn one_write_per_opening_with_its_author() {
        let mut t = tracker();
        assert_eq!(feed(&mut t, CREATE, 7, &create(1, DOC)), None);
        assert_eq!(feed(&mut t, WRITE, 7, &write(1)), None);
        let expected = (Op::Write, r"C:\Users\Ana\Documents\a.docx".to_owned(), 7, None);
        assert_eq!(feed(&mut t, CLEANUP, 7, &on(1)), Some(expected));
        // Windows recopie son cache sur le disque plus tard : rien de nouveau.
        assert_eq!(feed(&mut t, WRITE, SYSTEM, &write(1)), None);
        feed(&mut t, CLOSE, SYSTEM, &on(1));
        assert!(t.open.is_empty());
    }

    #[test]
    fn mapped_files_are_attributed_to_who_opened_them() {
        let mut t = tracker();
        feed(&mut t, CREATE, 7, &create(1, DOC));
        assert_eq!(feed(&mut t, CLEANUP, 7, &on(1)).map(|e| e.0), Some(Op::Read)); // à vérifier
        assert_eq!(feed(&mut t, WRITE, SYSTEM, &write(1)).map(|e| e.2), Some(7));
        assert_eq!(feed(&mut t, WRITE, SYSTEM, &write(1)), None);
    }

    #[test]
    fn the_cache_never_accuses_a_mere_reader() {
        let mut t = tracker();
        feed(&mut t, CREATE, 7, &create(1, DOC));
        feed(&mut t, CREATE, 8, &create(2, DOC)); // 8 ne fait que lire
        feed(&mut t, WRITE, 7, &write(1));
        assert_eq!(feed(&mut t, CLEANUP, 7, &on(1)).map(|e| e.2), Some(7));
        assert_eq!(feed(&mut t, CLEANUP, 8, &on(2)), None);
        assert_eq!(feed(&mut t, WRITE, SYSTEM, &write(2)), None);
    }

    #[test]
    fn never_closing_or_deleting_on_close_hides_nothing() {
        let mut t = tracker();
        feed(&mut t, CREATE, 7, &create(1, DOC));
        feed(&mut t, WRITE, 7, &write(1));
        assert!(t.overdue(2.5).is_empty());
        assert_eq!(t.overdue(4.0).len(), 1);
        assert!(t.overdue(6.0).is_empty());
        feed(&mut t, CREATE, 7, &create_with(2, DOC, DELETE_ON_CLOSE | 0x100_0000));
        assert_eq!(feed(&mut t, CLEANUP, 7, &on(2)).unwrap().0, Op::Delete);
    }

    #[test]
    fn closing_without_writing_asks_for_a_check() {
        let mut t = tracker();
        feed(&mut t, CREATE, 7, &create(1, DOC));
        feed(&mut t, CREATE, 8, &create(2, DOC));
        assert_eq!(feed(&mut t, CLEANUP, 7, &on(1)).map(|e| (e.0, e.2)), Some((Op::Read, 7)));
        feed(&mut t, CREATE, 9, &create(3, DOC));
        feed(&mut t, WRITE, 9, &write(3));
        assert_eq!(feed(&mut t, CLEANUP, 9, &on(3)).map(|e| e.0), Some(Op::Write));
        assert_eq!(feed(&mut t, CLEANUP, 8, &on(2)), None); // l'écriture vient d'être attribuée
    }

    #[test]
    fn reading_and_other_folders_are_ignored() {
        let mut t = tracker();
        feed(&mut t, CREATE, 7, &create(1, DOC));
        assert_eq!(feed(&mut t, CLEANUP, 7, &on(1)).map(|e| e.0), Some(Op::Read));
        feed(&mut t, CREATE, 7, &create(2, r"\Device\HarddiskVolume3\Users\Ana\Documents2\a.docx"));
        feed(&mut t, CREATE, 7, &create(3, r"\Device\HarddiskVolume33\Users\Ana\Documents\a.docx"));
        assert_eq!(t.open.len(), 1);
        assert_eq!(feed(&mut t, CREATE_NEW, 999, &create(4, DOC)), None);
    }

    #[test]
    fn renames_links_and_deletions() {
        let mut t = tracker();
        feed(&mut t, CREATE, 7, &create(1, DOC));
        assert_eq!(feed(&mut t, RENAME, 7, &moved(1, 11, &format!("{DOC}.lien"))), None);
        let r = feed(&mut t, RENAME, 7, &moved(1, 65, &format!("{DOC}.lock"))).unwrap();
        assert_eq!((r.0, r.3.as_deref()), (Op::Rename, Some(r"C:\Users\Ana\Documents\a.docx.lock")));
        let out = feed(&mut t, RENAME, 7, &moved(1, 10, r"\Device\HarddiskVolume3\Temp\x")).unwrap();
        assert_eq!((out.0, out.1.as_str()), (Op::Delete, r"C:\Users\Ana\Documents\a.docx.lock"));
        assert_eq!(feed(&mut t, DELETE, 7, &moved(1, 13, DOC)).unwrap().0, Op::Delete);
    }

    #[test]
    fn truncated_events_do_not_panic() {
        let mut t = tracker();
        for id in IDS {
            for version in 0..2 {
                for n in 0..60 {
                    t.feed(&Raw { id, version, pid: 7, ts: 1.0, data: &vec![0xFF; n] });
                }
            }
        }
    }
}
