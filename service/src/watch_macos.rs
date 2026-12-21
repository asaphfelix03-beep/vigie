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
