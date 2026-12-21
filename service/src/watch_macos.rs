//! Traduit les événements de macOS en événements de fichiers, avec le programme responsable.
//!
//! Apple réserve sa surveillance (Endpoint Security) aux éditeurs qu'il a agréés, mais livre avec macOS 13 et
//! suivants l'outil `eslogger`, qui la donne ligne par ligne, en JSON, à un administrateur.

use crate::Log;
use crate::guard::Seen;
use crate::vault::now;
use serde_json::Value;
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use vigie_moteur::engine::{Event, Op};

/// Un programme qui ne referme jamais ses fichiers est jugé quand même, après ce délai.
const OVERDUE_S: f64 = 2.0;

/// Signale les événements des dossiers surveillés jusqu'à ce que `stop` soit vrai.
pub fn listen(
    roots: &[PathBuf],
    stop: &AtomicBool,
    lost: &AtomicU32,
    _: Option<&Log>,
    emit: &mut dyn FnMut(Seen),
) -> io::Result<()> {
    let mut logger = Command::new("/usr/bin/eslogger")
        .args(["close", "create", "rename", "unlink", "write"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Il passe sous silence les programmes de son propre groupe : qu'il y soit seul.
        .process_group(0)
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("macOS 13 ou plus récent est nécessaire ({e})")))?;
    let mut tracker = Tracker::new(roots, vec![std::process::id(), logger.id()]);
    let mut lines = BufReader::with_capacity(1 << 20, logger.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?);
    let mut line = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        line.clear();
        if lines.read_until(b'\n', &mut line)? == 0 {
            let mut why = String::new();
            if let Some(mut e) = logger.stderr.take() {
                e.read_to_string(&mut why)?;
            }
            logger.wait()?;
            return Err(io::Error::other(refusal(&why)));
        }
        let ts = now();
        tracker.feed(&line, ts, lost).into_iter().for_each(&mut *emit);
        tracker.overdue(ts).into_iter().for_each(&mut *emit);
    }
    logger.kill()?;
    logger.wait().map(|_| ())
}

fn refusal(why: &str) -> String {
    // eslogger : « Not permitted to create an ES Client. »
    if why.to_lowercase().contains("permitted") {
        "macOS attend votre autorisation. Dans Réglages Système, Confidentialité et sécurité, Accès complet au \
         disque, ajoutez et activez « vigie-service » (dossier /Library/Application Support/Vigie). La protection \
         démarre ensuite d'elle-même en moins d'une minute."
            .into()
    } else {
        format!("la surveillance de macOS s'est arrêtée. {}", why.trim())
    }
}

struct Tracker {
    roots: Vec<PathBuf>,
    /// Noms des dossiers : une ligne qui n'en contient aucun est écartée sans être analysée. Vide si l'un d'eux
    /// a un caractère que le JSON peut écrire autrement. Le nom seul, car `eslogger` écrit « \/ » pour « / ».
    hints: Vec<String>,
    /// Écritures constatées et pas encore signalées : fichier, auteur, première écriture.
    writing: HashMap<(PathBuf, u32), f64>,
    checked: f64,
    next: Option<u64>,
    ignored: Vec<u32>,
}

impl Tracker {
    fn new(roots: &[PathBuf], ignored: Vec<u32>) -> Self {
        let names = roots.iter().filter_map(|r| Some(r.file_name()?.to_string_lossy().into_owned()));
        let hints: Vec<String> =
            names.filter(|n| n.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))).collect();
        Tracker {
            roots: roots.to_vec(),
            hints: if hints.len() == roots.len() { hints } else { Vec::new() },
            writing: HashMap::new(),
            checked: 0.0,
            next: None,
            ignored,
        }
    }

    fn watched(&self, path: Option<&Value>) -> Option<PathBuf> {
        let p = Path::new(path?.as_str()?);
        self.roots.iter().any(|r| p.starts_with(r) && p != r).then(|| p.to_path_buf())
    }

    fn feed(&mut self, line: &[u8], ts: f64, lost: &AtomicU32) -> Vec<Seen> {
        let Ok(text) = std::str::from_utf8(line) else { return Vec::new() };
        // Numéro d'ordre : un trou est un événement que macOS a dû abandonner.
        let number = text.rsplit_once("\"global_seq_num\":").and_then(|(_, n)| {
            let end = n.find(|c: char| !c.is_ascii_digit()).unwrap_or(n.len());
            n[..end].parse::<u64>().ok()
        });
        if let Some(n) = number {
            let missing = self.next.map_or(0, |next| n.saturating_sub(next));
            lost.fetch_add(u32::try_from(missing).unwrap_or(u32::MAX), Ordering::Relaxed);
            self.next = Some(n + 1);
        }
        if !self.hints.is_empty() && !self.hints.iter().any(|h| text.contains(h.as_str())) {
            return Vec::new();
        }
        let Ok(v) = serde_json::from_str::<Value>(text) else { return Vec::new() };
        let Some(pid) = v.pointer("/process/audit_token/pid").and_then(Value::as_u64).map(|p| p as u32) else {
            return Vec::new();
        };
        let Some((kind, e)) = v["event"].as_object().and_then(|o| o.iter().next()) else { return Vec::new() };
        if self.ignored.contains(&pid) {
            return Vec::new();
        }
        let seen = |op, path: PathBuf, dest, sure| {
            vec![Seen { event: Event { ts, op, path, dest, pid: Some(pid), process: None }, sure }]
        };
        // Fichier existant, ou dossier et nom d'un fichier à venir.
        let target = |d: &Value| {
            self.watched(d.pointer("/existing_file/path")).or_else(|| {
                let folder = d.pointer("/new_path/dir/path")?.as_str()?;
                let name = d.pointer("/new_path/filename")?.as_str()?;
                self.watched(Some(&Path::new(folder).join(name).to_string_lossy().into()))
            })
        };
        match kind.as_str() {
            "create" => target(&e["destination"]).map(|p| seen(Op::Create, p, None, true)).unwrap_or_default(),
            "write" => {
                if let Some(p) = self.watched(e.pointer("/target/path")) {
                    self.writing.entry((p, pid)).or_insert(ts);
                }
                Vec::new()
            }
            "close" => {
                let Some(p) = self.watched(e.pointer("/target/path")) else { return Vec::new() };
                let wrote = self.writing.remove(&(p.clone(), pid)).is_some();
                if wrote || e["modified"] == true {
                    seen(Op::Write, p, None, true)
                } else if e["was_mapped_writable"] == true {
                    // Projection en mémoire : le gardien vérifiera le contenu, l'auteur n'est que déduit.
                    seen(Op::Read, p, None, false)
                } else {
                    Vec::new()
                }
            }
            "unlink" => {
                self.watched(e.pointer("/target/path")).map(|p| seen(Op::Delete, p, None, true)).unwrap_or_default()
            }
            "rename" => match (self.watched(e.pointer("/source/path")), target(&e["destination"])) {
                (Some(a), Some(b)) => {
                    if let Some(since) = self.writing.remove(&(a.clone(), pid)) {
                        self.writing.insert((b.clone(), pid), since); // renommé pendant l'écriture
                    }
                    seen(Op::Rename, a, Some(b), true)
                }
                // Sorti des dossiers surveillés : pour l'utilisateur, il a disparu.
                (Some(a), None) => seen(Op::Delete, a, None, true),
                // Venu d'ailleurs, peut-être par-dessus un original.
                (None, Some(b)) => seen(Op::Write, b, None, true),
                (None, None) => Vec::new(),
            },
            _ => Vec::new(),
        }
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

    /// Lignes de même forme que celles relevées sous macOS 26, « \/ » compris.
    fn line(number: u64, pid: u32, event: &str) -> String {
        format!(
            r#"{{"global_seq_num":{number},"event":{{{event}}},"process":{{"responsible_audit_token":{{"pid":1}},"audit_token":{{"pid":{pid}}}}}}}"#
        )
        .replace("~", r"\/Users\/ana\/Documents")
    }

    #[test]
    fn follows_writes_to_their_author() {
        let mut t = Tracker::new(&["/Users/ana/Documents".into()], vec![5]);
        let lost = AtomicU32::new(0);
        let mut number = 0;
        let mut ops = |pid, event: &str| -> Vec<(Op, bool, Option<PathBuf>)> {
            number += 1;
            let seen = t.feed(line(number, pid, event).as_bytes(), 0.0, &lost);
            seen.into_iter().map(|s| (s.event.op, s.sure, s.event.dest)).collect()
        };
        let close = |modified, mapped| {
            format!(
                r#""close":{{"target":{{"path":"~\/a.txt"}},"modified":{modified},"was_mapped_writable":{mapped}}}"#
            )
        };
        assert_eq!(ops(7, &close(true, false)), [(Op::Write, true, None)]);
        assert_eq!(ops(7, &close(false, true)), [(Op::Read, false, None)]);
        assert_eq!(ops(7, &close(false, false)), []);
        assert_eq!(ops(5, &close(true, false)), [], "le service lui-même");
        let new = r#""rename":{"destination_type":1,"destination":{"new_path":{"dir":{"path":"~"},"filename":"b.txt"}},"source":{"path":"~\/a.txt"}}"#;
        assert_eq!(ops(7, new), [(Op::Rename, true, Some("/Users/ana/Documents/b.txt".into()))]);
        let over = r#""rename":{"destination_type":0,"destination":{"existing_file":{"path":"~\/b.txt"}},"source":{"path":"\/tmp\/x"}}"#;
        assert_eq!(ops(7, over), [(Op::Write, true, None)]);
        assert_eq!(ops(7, r#""unlink":{"target":{"path":"~\/b.txt"}}"#), [(Op::Delete, true, None)]);
        assert_eq!(ops(7, r#""write":{"target":{"path":"~\/c.txt"}}"#), []);
        assert_eq!(ops(7, r#""write":{"target":{"path":"\/Users\/ana\/Documents2\/c.txt"}}"#), []);
        // Jamais refermé ; et deux événements abandonnés par macOS.
        let late = t.overdue(5.0);
        assert_eq!((late.len(), late[0].event.path.to_str()), (1, Some("/Users/ana/Documents/c.txt")));
        t.feed(line(12, 7, &close(false, false)).as_bytes(), 0.0, &lost);
        assert_eq!(lost.load(Ordering::Relaxed), 2);
    }
}
