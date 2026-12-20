//! Le gardien : juge chaque écriture, garde les copies, gèle le programme qui détruit les fichiers.
//!
//! Le moteur reçoit tous les événements sous une seule identité : une attaque répartie entre
//! plusieurs programmes reste une attaque. Les auteurs sont notés à part, fichier par fichier.

use crate::vault::{Added, Stamp, Vault, cloud_only, now, stamp};
use crate::watch::Seen;
use crate::win::{self, Process};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vigie_moteur::engine::{Alert, Engine, Event, Op, key};
use vigie_moteur::profile::{Profile, analyze};
use vigie_moteur::rules::{THRESHOLD, judge};

const SKIP_DIRS: [&str; 6] = ["appdata", "node_modules", ".git", ".venv", "__pycache__", "$recycle.bin"];
/// Après une alerte, un seul original abîmé de plus suffit à geler son auteur, pendant ce temps.
const ATTACK_S: f64 = 600.0;
/// Auteur seulement déduit : il faut le retrouver derrière autant de fichiers pour le geler.
const CORROBORATED: usize = 3;
const HEARTBEAT_S: f64 = 5.0;
const FILES_SHOWN: usize = 200;

/// Programmes sans lesquels Windows n'est plus utilisable. Reconnus à leur emplacement complet :
/// un rançongiciel nommé « svchost.exe » ailleurs est gelé comme un autre.
const PROTECTED: [&str; 11] = [
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "ctfmon.exe",
];

pub enum Msg {
    Seen(Seen),
    Known(PathBuf, Box<Profile>),
    Scanned,
    Command(Command),
    Stop,
}

#[derive(Clone, Copy, Debug)]
pub enum Command {
    /// « C'était moi » : tout repart et les fichiers en cause deviennent l'état normal.
    Mine,
    /// Arrêter définitivement les programmes gelés.
    Kill,
    /// L'attaque est finie : arrêter ce qui est gelé et reprendre la protection.
    Over,
}

enum Job {
    Scan(PathBuf, Stamp),
    Copy(PathBuf, Stamp),
    Gone(PathBuf),
    Renamed(PathBuf, PathBuf),
    Missed(&'static str),
    /// Fin de l'inventaire : noter les fichiers disparus pendant l'arrêt du service.
    Sweep,
}

#[derive(Default)]
struct Stats {
    files: usize,
    bytes: u64,
    missed: BTreeMap<&'static str, usize>,
}

struct Suspect {
    path: PathBuf,
    first: f64,
    /// (programme, heure, constaté)
    by: Vec<(u32, f64, bool)>,
}

struct Frozen {
    pid: u32,
    image: PathBuf,
    started: f64,
    state: &'static str,
    /// Présent tant que le programme est gelé : empêche aussi la réutilisation de son numéro.
    handle: Option<Process>,
    times: u32,
    at: f64,
}

pub struct Guard {
    roots: Vec<PathBuf>,
    state_file: PathBuf,
    engine: Engine,
    frozen_vault: Arc<AtomicBool>,
    jobs: Sender<Job>,
    inbox: Sender<Msg>,
    stats: Arc<Mutex<Stats>>,
    lost: Arc<AtomicU32>,
    suspects: HashMap<String, Suspect>,
    /// Écrits puis déplacés avant d'avoir pu être lus : jugés à leur nouvel emplacement.
    moved_away: HashSet<String>,
    programs: Vec<Frozen>,
    allowed: Vec<Process>,
    attack_until: f64,
    alert: Option<Value>,
    scans: usize,
    saved: f64,
    windows: PathBuf,
    system: PathBuf,
    pub log: Option<Box<dyn FnMut(Value) + Send>>,
}

impl Guard {
    /// `vault` doit avoir été ouvert sur les mêmes dossiers que `roots`.
    pub fn new(
        roots: Vec<PathBuf>,
        data: &Path,
        vault: Vault,
        lost: Arc<AtomicU32>,
    ) -> io::Result<(Self, Receiver<Msg>)> {
        let (inbox, messages) = channel();
        let (jobs, work) = channel();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let mut guard = Guard {
            state_file: data.join("etat.json"),
            engine: Engine::new(&[]),
            frozen_vault: vault.frozen.clone(),
            jobs,
            inbox,
            stats: stats.clone(),
            lost,
            suspects: HashMap::new(),
            moved_away: HashSet::new(),
            programs: Vec::new(),
            allowed: Vec::new(),
            attack_until: 0.0,
            alert: None,
            scans: 0,
            saved: 0.0,
            windows: win::known_folder(&win::FOLDERID_Windows)?,
            system: win::known_folder(&win::FOLDERID_System)?,
            log: None,
            roots,
        };
        guard.reload();
        let roots = guard.roots.clone();
        std::thread::spawn(move || keep_copies(vault, &roots, &work, &stats));
        Ok((guard, messages))
    }

    pub fn inbox(&self) -> Sender<Msg> {
        self.inbox.clone()
    }

    /// Une alerte survit à un redémarrage du service : les programmes gelés restent sous contrôle.
    fn reload(&mut self) {
        let Some(old) = fs::read(&self.state_file).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else {
            return;
        };
        if old["alerte"].is_null() {
            return;
        }
        self.alert = Some(old["alerte"].clone());
        self.attack_until = now() + ATTACK_S;
        self.frozen_vault.store(true, Ordering::Relaxed);
        for p in old["programmes"].as_array().into_iter().flatten().filter(|p| p["etat"] == "gelé") {
            let (Some(pid), Some(started)) = (p["pid"].as_u64(), p["demarre"].as_f64()) else { continue };
            if let Ok(handle) = Process::open(pid as u32)
                && (handle.started - started).abs() < 0.001
            {
                self.programs.push(Frozen {
                    pid: handle.pid,
                    image: handle.image.clone(),
                    started,
                    state: "gelé",
                    handle: Some(handle),
                    times: p["fois"].as_u64().unwrap_or(1) as u32,
                    at: now(),
                });
            }
        }
    }

    pub fn run(&mut self, messages: &Receiver<Msg>) {
        self.scan(self.roots.clone(), true);
        // Vérifications de fichiers refermés sans écriture : après tout le reste, une fois par fichier.
        let (mut checks, mut queued) = (VecDeque::new(), HashSet::new());
        loop {
            let next = if checks.is_empty() {
                messages.recv_timeout(Duration::from_secs(1))
            } else {
                messages.try_recv().map_err(|e| match e {
                    TryRecvError::Empty => RecvTimeoutError::Timeout,
                    TryRecvError::Disconnected => RecvTimeoutError::Disconnected,
                })
            };
            match next {
                Ok(Msg::Seen(s)) if s.event.op == Op::Read => {
                    if queued.len() < 100_000 && queued.insert(s.event.path.clone()) {
                        checks.push_back(s);
                    }
                }
                Ok(Msg::Seen(s)) => self.see(s),
                Ok(Msg::Known(path, profile)) => self.engine.learn(&path, *profile),
                Ok(Msg::Scanned) => self.scans -= 1,
                Ok(Msg::Command(c)) => self.command(c),
                Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => return self.save(false),
                Err(RecvTimeoutError::Timeout) => {
                    if let Some(s) = checks.pop_front() {
                        queued.remove(&s.event.path);
                        self.see(s);
                    }
                }
            }
            if now() - self.saved > HEARTBEAT_S {
                self.allowed.retain(Process::alive);
                self.save(true);
            }
        }
    }

    fn scan(&mut self, dirs: Vec<PathBuf>, sweep: bool) {
        self.scans += 1;
        let (inbox, jobs) = (self.inbox.clone(), self.jobs.clone());
        std::thread::spawn(move || {
            take_stock(dirs, &inbox, &jobs);
            if sweep {
                let _ = jobs.send(Job::Sweep);
            }
            let _ = inbox.send(Msg::Scanned);
        });
    }

    fn skipped(&self, path: &Path) -> bool {
        let inside = self.roots.iter().find_map(|r| strip(path, r));
        inside.is_none_or(|rest| rest.components().any(|c| matches!(c, Component::Normal(n) if skip_dir(n))))
    }

    fn see(&mut self, Seen { event: ev, sure }: Seen) {
        let pid = ev.pid.unwrap_or(0);
        let target = ev.dest.clone().unwrap_or_else(|| ev.path.clone());
        if self.skipped(&target) || cloud_only(&target) {
            return;
        }
        if target.is_dir() {
            // Dossier renommé, ou venu d'ailleurs avec son contenu.
            if ev.dest.is_some() {
                self.engine.folder_moved(&ev.path, &target);
            }
            if matches!(ev.op, Op::Rename | Op::Write) {
                self.scan(vec![target], true);
            }
            return;
        }
        if ev.op == Op::Read {
            // Fermé sans écriture visible : projection en mémoire ? Un fichier déjà attribué n'accuse pas
            // celui qui le lit ensuite.
            if self.suspects.contains_key(&key(&target)) || !self.engine.changed(&target) {
                return;
            }
            return self.see(Seen { event: Event { op: Op::Write, ..ev }, sure: false });
        }
        if ev.op == Op::Write && !target.exists() {
            if self.moved_away.len() > 10_000 {
                self.moved_away.clear();
            }
            self.moved_away.insert(key(&target));
            return;
        }
        let replay = ev.op != Op::Write && self.moved_away.remove(&key(&ev.path));
        if replay && let (Op::Rename, Some(dest)) = (ev.op, &ev.dest) {
            let write = Event { op: Op::Write, path: dest.clone(), dest: None, ..ev.clone() };
            self.see(Seen { event: ev.clone(), sure });
            return self.see(Seen { event: write, sure });
        }
        let seen = stamp(&target);
        if self.allowed.iter().any(|p| p.pid == pid) && ev.op == Op::Write {
            self.engine.accept(&target);
            self.copy(target, seen);
            return;
        }
        let alert = self.engine.handle(&Event { pid: None, ..ev.clone() });
        match self.engine.judged.take() {
            Some(j) if j.suspicious => {
                let s = self.suspects.entry(j.key).or_insert_with(|| Suspect {
                    path: target,
                    first: ev.ts,
                    by: Vec::new(),
                });
                s.by.push((pid, ev.ts, sure));
                if j.known && now() < self.attack_until {
                    self.attack_until = now() + ATTACK_S;
                    self.stop_authors(&HashSet::from([pid]));
                }
            }
            Some(_) => {
                self.copy(target, seen);
                if ev.dest.is_some() {
                    let _ = self.jobs.send(Job::Gone(ev.path));
                }
            }
            None => {
                let job = match (ev.op, ev.dest) {
                    (Op::Delete, _) => Job::Gone(ev.path),
                    (Op::Rename, Some(dest)) => Job::Renamed(ev.path, dest),
                    _ => return,
                };
                let _ = self.jobs.send(job);
            }
        }
        if let Some(a) = alert {
            self.alerted(&a);
        }
    }

    fn copy(&self, path: PathBuf, seen: Option<Stamp>) {
        if let Some(s) = seen {
            let _ = self.jobs.send(Job::Copy(path, s));
        }
    }

    fn alerted(&mut self, a: &Alert) {
        self.frozen_vault.store(true, Ordering::Relaxed);
        self.attack_until = now() + ATTACK_S;
        let of_alert = || a.files.iter().filter_map(|f| self.suspects.get(f));
        let pids = of_alert().flat_map(|s| s.by.iter().map(|b| b.0)).collect();
        // Attaque lente : elle a commencé bien avant l'alerte, au premier fichier suspect.
        let first = of_alert().map(|s| s.first).fold(a.ts, f64::min);
        self.stop_authors(&pids);
        if self.alert.is_none() {
            self.alert = Some(json!({
                "ts": a.ts,
                "depuis": first - 60.0,
                "regle": a.rule,
                "raisons": a.reasons,
            }));
        }
        self.save(true);
    }

    /// Gèle ceux de `pids` dont la responsabilité est établie.
    fn stop_authors(&mut self, pids: &HashSet<u32>) {
        let mut authors: HashMap<u32, (f64, usize, bool)> = HashMap::new();
        for s in self.suspects.values() {
            let mut here: HashMap<u32, (f64, bool)> = HashMap::new();
            for &(pid, ts, sure) in s.by.iter().filter(|b| pids.contains(&b.0)) {
                let e = here.entry(pid).or_default();
                *e = (e.0.max(ts), e.1 || sure);
            }
            for (pid, (ts, sure)) in here {
                let e = authors.entry(pid).or_default();
                *e = (e.0.max(ts), e.1 + 1, e.2 || sure);
            }
        }
        for (pid, (last, files, sure)) in authors {
            if sure || files >= CORROBORATED {
                self.freeze(pid, last);
            }
        }
    }

    fn freeze(&mut self, pid: u32, wrote_at: f64) {
        if pid <= 4 || pid == std::process::id() {
            return;
        }
        if let Some(p) = self.programs.iter_mut().find(|p| p.pid == pid && p.handle.is_some()) {
            // Une écriture nettement après le gel : un complice l'a réveillé.
            if wrote_at > p.at + 0.5
                && let Some(h) = &p.handle
                && h.suspend().is_ok()
            {
                p.times += 1;
                p.at = now();
            }
            return;
        }
        let opened = Process::open(pid);
        let (mut image, mut started, mut kept) = (PathBuf::new(), 0.0, None);
        let state = match opened {
            Err(e) if e.raw_os_error() == Some(87) => "terminé",
            Err(_) => "refusé",
            Ok(h) => {
                (image, started) = (h.image.clone(), h.started);
                if h.started > wrote_at {
                    return; // numéro réattribué depuis à un autre programme
                }
                if h.critical() || self.protected(&h.image) {
                    "protégé"
                } else if h.suspend().is_ok() {
                    kept = Some(h);
                    "gelé"
                } else {
                    "refusé"
                }
            }
        };
        if self.programs.iter().any(|p| p.pid == pid && p.state == state) {
            return;
        }
        let p = Frozen { pid, image, started, state, handle: kept, times: 1, at: now() };
        self.note(json!({ "op": "programme", "ecrit": wrote_at, "programme": describe(&p) }));
        self.programs.push(p);
        self.save(true); // relancé à cet instant, le service doit retrouver ce programme
    }

    fn protected(&self, image: &Path) -> bool {
        let same = |p: PathBuf| key(&p) == key(image);
        same(self.windows.join("explorer.exe")) || PROTECTED.iter().any(|n| same(self.system.join(n)))
    }

    fn command(&mut self, c: Command) {
        self.note(json!({ "op": "commande", "commande": format!("{c:?}") }));
        for p in &mut self.programs {
            let Some(h) = p.handle.take() else { continue };
            if matches!(c, Command::Mine) {
                let _ = (0..p.times).try_for_each(|_| h.resume());
                p.state = "relancé";
                self.allowed.push(h);
            } else if h.kill().is_ok() || !h.alive() {
                p.state = "arrêté";
            } else {
                p.handle = Some(h);
            }
        }
        if !matches!(c, Command::Kill) {
            self.alert = None;
            self.attack_until = 0.0;
            self.programs.retain(|p| p.handle.is_some());
            self.engine.reset();
            self.frozen_vault.store(false, Ordering::Relaxed);
            for s in std::mem::take(&mut self.suspects).into_values() {
                if matches!(c, Command::Mine) {
                    self.engine.accept(&s.path);
                    let seen = stamp(&s.path);
                    self.copy(s.path, seen);
                }
            }
            // Rien n'a été copié pendant l'alerte.
            self.scan(self.roots.clone(), true);
        }
        self.save(true);
    }

    fn note(&mut self, v: Value) {
        if let Some(log) = &mut self.log {
            log(v);
        }
    }

    /// Écrit l'état que lit l'application. Elle ne peut que le lire.
    fn save(&mut self, active: bool) {
        self.saved = now();
        let stats = self.stats.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let files: Vec<_> = self.suspects.values().take(FILES_SHOWN).map(|s| &s.path).collect();
        let state = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "actif": active,
            "ts": self.saved,
            "dossiers": self.roots,
            "inventaire": self.scans > 0,
            "proteges": stats.files,
            "octets": stats.bytes,
            "sans_copie": stats.missed,
            "perdus": self.lost.load(Ordering::Relaxed),
            "alerte": self.alert,
            "fichiers": if self.alert.is_some() { files } else { Vec::new() },
            "nb_fichiers": self.suspects.len(),
            "programmes": self.programs.iter().map(describe).collect::<Vec<_>>(),
        });
        drop(stats);
        // Remplacement d'un coup : l'application ne lit jamais un état à moitié écrit. Si elle le
        // lit à cet instant, l'écriture échoue et le battement suivant la refait.
        let tmp = self.state_file.with_extension("tmp");
        if fs::write(&tmp, state.to_string()).and_then(|()| fs::rename(&tmp, &self.state_file)).is_err() {
            self.saved = now() - HEARTBEAT_S + 0.5;
        }
    }
}

fn describe(p: &Frozen) -> Value {
    json!({
        "pid": p.pid,
        "nom": p.image.file_name().map(|n| n.to_string_lossy()),
        "chemin": p.image,
        "demarre": p.started,
        "etat": p.state,
        "fois": p.times,
        "gel": p.at,
    })
}

fn skip_dir(name: &std::ffi::OsStr) -> bool {
    SKIP_DIRS.contains(&name.to_string_lossy().to_lowercase().as_str())
}

/// Suite de `path` sous `root`, sans tenir compte des majuscules.
fn strip(path: &Path, root: &Path) -> Option<PathBuf> {
    let (p, r) = (path.to_string_lossy().to_lowercase(), root.to_string_lossy().to_lowercase());
    p.strip_prefix(&format!("{}\\", r.trim_end_matches('\\'))).map(PathBuf::from)
}

/// Empreinte et première copie de chaque fichier, la surveillance étant déjà active.
fn take_stock(mut todo: Vec<PathBuf>, inbox: &Sender<Msg>, jobs: &Sender<Job>) {
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let sent = match entry.file_type() {
                Ok(t) if t.is_dir() && !skip_dir(&entry.file_name()) => {
                    todo.push(path);
                    Ok(())
                }
                Ok(t) if t.is_file() => {
                    if cloud_only(&path) {
                        jobs.send(Job::Missed("en ligne seulement"))
                    } else if let (Some(seen), Ok(profile)) = (stamp(&path), analyze(&path, false)) {
                        let _ = inbox.send(Msg::Known(path.clone(), Box::new(profile)));
                        jobs.send(Job::Scan(path, seen))
                    } else {
                        jobs.send(Job::Missed("illisible"))
                    }
                }
                _ => Ok(()),
            };
            if sent.is_err() {
                return; // service arrêté
            }
        }
    }
}

/// Les copies ont leur propre fil : copier une vidéo ne retarde pas le jugement du fichier suivant.
fn keep_copies(mut vault: Vault, roots: &[PathBuf], work: &Receiver<Job>, stats: &Mutex<Stats>) {
    let mut missed: BTreeMap<&'static str, usize> = BTreeMap::new();
    while let Ok(job) = work.recv() {
        let done = match job {
            Job::Scan(path, seen) => {
                // Connu, mais changé pendant l'arrêt du service : copié seulement s'il est sain.
                let altered = vault.has(&path)
                    && !vault.up_to_date(&path, seen)
                    && analyze(&path, true).is_ok_and(|p| judge(&p, None).score >= THRESHOLD);
                (!altered).then(|| vault.add(&path, Some(seen)))
            }
            Job::Copy(path, seen) => Some(vault.add(&path, Some(seen))),
            Job::Gone(path) => {
                if !path.exists() {
                    vault.mark_gone(&path);
                }
                None
            }
            Job::Renamed(from, to) => {
                vault.renamed(&from, &to);
                None
            }
            Job::Missed(why) => {
                *missed.entry(why).or_default() += 1;
                None
            }
            Job::Sweep => {
                for p in vault.paths() {
                    if roots.iter().any(|r| strip(&p, r).is_some()) && !p.exists() {
                        vault.mark_gone(&p);
                    }
                }
                None
            }
        };
        match done {
            Some(Added::TooBig) => *missed.entry("trop gros").or_default() += 1,
            Some(Added::Full) => *missed.entry("plein").or_default() += 1,
            _ => {}
        }
        let (files, bytes) = vault.stats();
        if let Ok(mut s) = stats.lock() {
            *s = Stats { files, bytes, missed: missed.clone() };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scene {
        base: PathBuf,
        docs: PathBuf,
        guard: Guard,
        messages: Receiver<Msg>,
    }

    fn scene(name: &str) -> Scene {
        let base = std::env::temp_dir().join(format!("gardien-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("docs")).unwrap();
        let base = win::plain(&base.canonicalize().unwrap());
        let docs = base.join("docs");
        for i in 0..8 {
            fs::write(docs.join(format!("{i}.txt")), format!("Bonjour, ceci est la note {i}.\n").repeat(400)).unwrap();
        }
        let (guard, messages) = open(&base, &docs);
        Scene { base, docs, guard, messages }
    }

    fn open(base: &Path, docs: &Path) -> (Guard, Receiver<Msg>) {
        let data = base.join("donnees");
        fs::create_dir_all(&data).unwrap();
        let vault = Vault::open(&data, &[docs.to_path_buf()], 1 << 30, |_| u64::MAX).unwrap();
        Guard::new(vec![docs.to_path_buf()], &data, vault, Arc::default()).unwrap()
    }

    /// Octets sans structure, comme un contenu chiffré.
    fn noise(seed: u64) -> Vec<u8> {
        let mut x = seed * 2 + 1;
        let next = |x: &mut u64| {
            *x ^= *x << 13;
            *x ^= *x >> 7;
            *x ^= *x << 17;
            (*x >> 32) as u8
        };
        (0..20_000).map(|_| next(&mut x)).collect()
    }

    fn victim() -> std::process::Child {
        std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    impl Scene {
        /// Traite l'inventaire sans lancer la boucle.
        fn settle(&mut self) {
            self.guard.scan(vec![self.docs.clone()], true);
            while self.guard.scans > 0 {
                match self.messages.recv().unwrap() {
                    Msg::Known(p, profile) => self.guard.engine.learn(&p, *profile),
                    Msg::Scanned => self.guard.scans -= 1,
                    _ => {}
                }
            }
            for _ in 0..100 {
                if self.guard.stats.lock().unwrap().files >= 8 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("copies manquantes");
        }

        fn encrypt(&mut self, i: usize, pid: u32, sure: bool) {
            let path = self.docs.join(format!("{i}.txt"));
            fs::write(&path, noise(i as u64)).unwrap();
            let event = Event { ts: now(), op: Op::Write, path, dest: None, pid: Some(pid), process: None };
            self.guard.see(Seen { event, sure });
        }

        fn states(&self) -> Vec<(u32, &'static str)> {
            self.guard.programs.iter().map(|p| (p.pid, p.state)).collect()
        }
    }

    #[test]
    fn a_file_renamed_before_it_could_be_read_is_judged_where_it_went() {
        let mut s = scene("renomme");
        s.settle();
        let mut a = victim();
        std::thread::sleep(Duration::from_millis(200));
        for i in 0..3 {
            let (path, dest) = (s.docs.join(format!("{i}.txt")), s.docs.join(format!("{i}.txt.lock")));
            fs::write(&path, noise(i)).unwrap();
            fs::rename(&path, &dest).unwrap();
            let ev = |op, dest| Event { ts: now(), op, path: path.clone(), dest, pid: Some(a.id()), process: None };
            s.guard.see(Seen { event: ev(Op::Write, None), sure: true });
            s.guard.see(Seen { event: ev(Op::Rename, Some(dest)), sure: true });
        }
        assert_eq!(s.states(), [(a.id(), "gelé")]);
        s.guard.command(Command::Kill);
        a.wait().unwrap();
        let _ = fs::remove_dir_all(&s.base);
    }

    #[test]
    fn an_attack_shared_between_programs_freezes_them_all() {
        let mut s = scene("partage");
        s.settle();
        let (mut a, mut b, mut c) = (victim(), victim(), victim());
        std::thread::sleep(Duration::from_millis(200));
        for (i, p) in [a.id(), b.id(), a.id()].into_iter().enumerate() {
            assert!(s.states().is_empty());
            s.encrypt(i, p, true);
        }
        let mut frozen = s.states();
        frozen.sort_unstable();
        let mut expected = vec![(a.id(), "gelé"), (b.id(), "gelé")];
        expected.sort_unstable();
        assert_eq!(frozen, expected);
        assert!(s.guard.frozen_vault.load(Ordering::Relaxed));
        // Pendant l'attaque, un seul fichier suffit.
        s.encrypt(3, c.id(), true);
        assert!(s.states().contains(&(c.id(), "gelé")));

        // Le service redémarre : il garde la main.
        let (guard, messages) = open(&s.base, &s.docs);
        (s.guard, s.messages) = (guard, messages);
        assert_eq!(s.states().len(), 3);
        assert!(s.guard.frozen_vault.load(Ordering::Relaxed));
        s.guard.command(Command::Over);
        for p in [&mut a, &mut b, &mut c] {
            assert_eq!(p.wait().unwrap().code(), Some(1));
        }
        assert!(s.guard.alert.is_none() && s.states().is_empty());
        let _ = fs::remove_dir_all(&s.base);
    }

    #[test]
    fn mine_resumes_and_stops_accusing() {
        let mut s = scene("moi");
        s.settle();
        let mut a = victim();
        std::thread::sleep(Duration::from_millis(200));
        for i in 0..3 {
            s.encrypt(i, a.id(), true);
        }
        assert_eq!(s.states(), [(a.id(), "gelé")]);
        s.guard.command(Command::Mine);
        for i in 3..7 {
            s.encrypt(i, a.id(), true);
        }
        assert!(s.guard.alert.is_none() && s.states().is_empty());
        a.kill().unwrap();
        a.wait().unwrap();
        let _ = fs::remove_dir_all(&s.base);
    }

    #[test]
    fn a_deduced_author_needs_several_files_and_windows_is_spared() {
        let mut s = scene("deduit");
        s.settle();
        let (mut a, mut b) = (victim(), victim());
        std::thread::sleep(Duration::from_millis(200));
        s.encrypt(0, a.id(), true);
        s.encrypt(1, a.id(), true);
        s.encrypt(2, b.id(), false);
        assert_eq!(s.states(), [(a.id(), "gelé")]);
        s.encrypt(3, b.id(), false);
        assert_eq!(s.states().len(), 1);
        s.encrypt(4, b.id(), false);
        assert_eq!(s.states().len(), 2);
        assert!(s.guard.protected(&s.guard.system.join("SVCHOST.EXE")));
        assert!(!s.guard.protected(Path::new(r"C:\Users\Ana\svchost.exe")));
        s.guard.command(Command::Kill);
        a.wait().unwrap();
        b.wait().unwrap();
        let _ = fs::remove_dir_all(&s.base);
    }
}
