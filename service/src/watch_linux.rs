//! Traduit les événements de Linux (fanotify) en événements de fichiers, avec le programme responsable.

use crate::Log;
use crate::guard::Seen;
use crate::sys::fanotify::{
    Change, FAN_CLOSE_WRITE, FAN_CREATE, FAN_DELETE, FAN_MODIFY, FAN_ONDIR, FAN_Q_OVERFLOW, FAN_RENAME, Watch,
};
use crate::vault::now;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use vigie_moteur::engine::{Event, Op};

/// Un programme qui ne referme jamais ses fichiers est jugé quand même, après ce délai.
const OVERDUE_S: f64 = 2.0;

/// La même écoute que le service, ouverte puis refermée : dit avant l'installation ce qui ne va pas.
pub fn open(roots: &[PathBuf]) -> io::Result<Watch> {
    Watch::open(roots).map_err(|e| {
        let why = match e.raw_os_error() {
            Some(libc::EPERM) => "droits administrateur nécessaires",
            Some(libc::EINVAL | libc::ENOSYS) => "Linux 5.17 ou plus récent est nécessaire",
            Some(libc::ENODEV | libc::EOPNOTSUPP | libc::EXDEV) => {
                "le type de disque de ce dossier ne permet pas la protection renforcée"
            }
            _ => return e,
        };
        io::Error::new(e.kind(), format!("{why} ({e})"))
    })
}

/// Signale les événements des dossiers surveillés jusqu'à ce que `stop` soit vrai.
pub fn listen(
    roots: &[PathBuf],
    stop: &AtomicBool,
    lost: &AtomicU32,
    _: Option<&Log>,
    emit: &mut dyn FnMut(Seen),
) -> io::Result<()> {
    let mut watch = open(roots)?;
    let mut tracker = Tracker::new(roots, std::process::id());
    while !stop.load(Ordering::Relaxed) {
        watch.read(&mut |c| {
            if c.mask & FAN_Q_OVERFLOW != 0 {
                lost.fetch_add(1, Ordering::Relaxed);
            }
            tracker.feed(&c, now()).into_iter().for_each(&mut *emit);
        })?;
        tracker.overdue(now()).into_iter().for_each(&mut *emit);
    }
    Ok(())
}

struct Tracker {
    roots: Vec<PathBuf>,
    /// Écritures constatées et pas encore signalées : fichier, auteur, première écriture.
    writing: HashMap<(PathBuf, u32), f64>,
    checked: f64,
    me: u32,
}

impl Tracker {
    fn new(roots: &[PathBuf], me: u32) -> Self {
        Tracker { roots: roots.to_vec(), writing: HashMap::new(), checked: 0.0, me }
    }

    fn watched(&self, path: Option<&Path>) -> Option<PathBuf> {
        path.filter(|p| self.roots.iter().any(|r| p.starts_with(r) && *p != r)).map(Path::to_path_buf)
    }

    /// Le noyau réunit les événements d'un même fichier et d'un même auteur pas encore lus : un seul `Change`
    /// peut en contenir plusieurs, rendus ici dans l'ordre où ils ont un sens.
    fn feed(&mut self, c: &Change, ts: f64) -> Vec<Seen> {
        let (from, to) = (self.watched(c.path.as_deref()), self.watched(c.dest.as_deref()));
        if c.pid == self.me || (from.is_none() && to.is_none()) {
            return Vec::new();
        }
        let is = |bit: u64| c.mask & bit != 0;
        let seen = |op, path: PathBuf, dest, sure| {
            let event = Event { ts, op, path, dest, pid: Some(c.pid), process: None };
            Seen { event, sure }
        };
        if is(FAN_RENAME) {
            if let (Some(a), Some(b)) = (&from, &to)
                && let Some(since) = self.writing.remove(&(a.clone(), c.pid))
            {
                self.writing.insert((b.clone(), c.pid), since); // renommé pendant l'écriture
            }
            return match (from, to) {
                (Some(a), Some(b)) => vec![seen(Op::Rename, a, Some(b), true)],
                // Sorti des dossiers surveillés : pour l'utilisateur, il a disparu.
                (Some(a), None) => vec![seen(Op::Delete, a, None, true)],
                // Venu d'ailleurs, peut-être par-dessus un original.
                (None, Some(b)) => vec![seen(Op::Write, b, None, true)],
                (None, None) => Vec::new(),
            };
        }
        let Some(path) = from else { return Vec::new() };
        if is(FAN_ONDIR) {
            return Vec::new();
        }
        let mut out = Vec::new();
        // Supprimé puis recréé avant que l'événement soit lu : la suppression vient en premier.
        let reborn = is(FAN_DELETE) && is(FAN_CREATE) && path.exists();
        if reborn {
            out.push(seen(Op::Delete, path.clone(), None, true));
        }
        if is(FAN_CREATE) {
            out.push(seen(Op::Create, path.clone(), None, true));
        }
        if is(FAN_MODIFY) {
            self.writing.entry((path.clone(), c.pid)).or_insert(ts);
        }
        if is(FAN_CLOSE_WRITE) {
            if self.writing.remove(&(path.clone(), c.pid)).is_some() {
                out.push(seen(Op::Write, path.clone(), None, true));
            } else if !self.writing.keys().any(|w| w.0 == path) {
                // Ouvert pour écrire, refermé sans écriture visible : une projection en mémoire n'en produit pas.
                // Le gardien vérifiera le contenu ; l'auteur n'est que déduit.
                out.push(seen(Op::Read, path.clone(), None, false));
            }
        }
        if is(FAN_DELETE) && !reborn {
            out.push(seen(Op::Delete, path, None, true));
        }
        out
    }

    /// Fichiers modifiés depuis un moment et toujours pas refermés.
    fn overdue(&mut self, ts: f64) -> Vec<Seen> {
        if ts - self.checked < 1.0 {
            return Vec::new();
        }
        self.checked = ts;
        let late = self.writing.extract_if(|_, since| ts - *since > OVERDUE_S);
        late.map(|((path, pid), _)| Seen {
            event: Event { ts, op: Op::Write, path, dest: None, pid: Some(pid), process: None },
            sure: true,
        })
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(mask: u64, pid: u32, path: &str, dest: Option<&str>) -> Change {
        Change { mask, pid, path: Some(path.into()), dest: dest.map(Into::into) }
    }

    #[test]
    fn follows_writes_to_their_author() {
        let mut t = Tracker::new(&["/docs".into()], 1);
        let mut ops =
            |c: Change, ts| -> Vec<(Op, bool)> { t.feed(&c, ts).into_iter().map(|s| (s.event.op, s.sure)).collect() };
        assert_eq!(ops(change(FAN_MODIFY, 7, "/docs/a", None), 0.0), []);
        assert_eq!(ops(change(FAN_CLOSE_WRITE, 8, "/docs/a", None), 0.0), [], "8 n'a rien écrit");
        assert_eq!(ops(change(FAN_CLOSE_WRITE, 7, "/docs/a", None), 0.0), [(Op::Write, true)]);
        assert_eq!(ops(change(FAN_CLOSE_WRITE, 8, "/docs/a", None), 0.0), [(Op::Read, false)]);
        assert_eq!(
            ops(change(FAN_MODIFY | FAN_CLOSE_WRITE | FAN_CREATE, 7, "/docs/n", None), 0.0),
            [(Op::Create, true), (Op::Write, true)]
        );
        for ignored in ["/docsx/a", "/docs", "/ailleurs"] {
            assert_eq!(ops(change(FAN_MODIFY | FAN_CLOSE_WRITE, 7, ignored, None), 0.0), []);
        }
        assert_eq!(ops(change(FAN_MODIFY | FAN_CLOSE_WRITE, 1, "/docs/a", None), 0.0), [], "le service lui-même");
        assert_eq!(ops(change(FAN_RENAME, 7, "/tmp/a", Some("/docs/a")), 0.0), [(Op::Write, true)]);
        assert_eq!(ops(change(FAN_RENAME, 7, "/docs/a", Some("/tmp/a")), 0.0), [(Op::Delete, true)]);
        // Jamais refermé, et renommé entre-temps.
        ops(change(FAN_MODIFY, 9, "/docs/b", None), 10.0);
        assert_eq!(ops(change(FAN_RENAME, 9, "/docs/b", Some("/docs/c")), 10.5), [(Op::Rename, true)]);
        assert!(t.overdue(11.0).is_empty());
        let late = t.overdue(13.0);
        assert_eq!((late.len(), late[0].event.path.to_str(), late[0].event.pid), (1, Some("/docs/c"), Some(9)));
    }
}
