//! Corrélation : un fichier suspect n'est rien, plusieurs originaux détruits par le même programme
//! sont une attaque.
//!
//! * fenêtre de 60 s : 3 originaux chiffrés (2 avec un indice de contexte) ;
//! * cumul qui décroît de moitié en 6 h : rattrape les attaques lentes ;
//! * fichiers-pièges : la moindre écriture déclenche l'alerte.

use crate::format::{Format, ext_of};
use crate::profile::{Profile, analyze};
use crate::rules::{THRESHOLD, judge};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

const WINDOW_S: f64 = 60.0;
const WINDOW_FILES: usize = 3;
const SLOW_SCORE: f64 = 6.0;
const HALF_LIFE_S: f64 = 6.0 * 3600.0;
/// Une suppression ancienne n'explique plus un fichier chiffré d'aujourd'hui.
const DELETED_S: f64 = 24.0 * 3600.0;
const NOTE_FOLDERS: usize = 3;
const EXT_REPEAT: usize = 3;
const VERDICTS_KEPT: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Read,
    Create,
    Write,
    Rename,
    Delete,
}

#[derive(Clone, Debug)]
pub struct Event {
    /// Secondes.
    pub ts: f64,
    pub op: Op,
    pub path: PathBuf,
    /// Destination d'un renommage.
    pub dest: Option<PathBuf>,
    pub pid: Option<u32>,
    pub process: Option<String>,
}

impl Event {
    /// Clé d'agrégation : le PID, sinon le nom du programme.
    fn actor(&self) -> String {
        match (self.pid, &self.process) {
            (Some(pid), _) => format!("pid:{pid}"),
            (None, p) => format!("proc:{}", p.as_deref().unwrap_or("inconnu")),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Alert {
    pub ts: f64,
    pub actor: String,
    pub pid: Option<u32>,
    pub process: Option<String>,
    /// Un fichier-piège a été touché.
    pub critical: bool,
    pub rule: &'static str,
    pub score: f64,
    pub reasons: Vec<String>,
    pub files: Vec<String>,
}

/// Ce qui déclenche une alerte, avant de savoir à qui l'attribuer.
struct Finding {
    critical: bool,
    rule: &'static str,
    score: f64,
    reasons: Vec<String>,
    files: Vec<String>,
}

#[derive(Default)]
struct Actor {
    recent: VecDeque<(f64, String)>,
    suspicious: BTreeSet<String>,
    /// Suspects écrits sans écraser d'original.
    new_files: HashSet<String>,
    /// Originaux supprimés, et quand.
    deleted: HashMap<String, f64>,
    cumulative: f64,
    cumulative_new: f64,
    last_ts: f64,
    added_ext: BTreeMap<String, usize>,
    notes: BTreeMap<String, HashSet<PathBuf>>,
    alerted_at: Option<f64>,
}

/// Jugement du dernier fichier écrit.
#[derive(Clone, Debug)]
pub struct Judged {
    /// Chemin en minuscules, comme dans `Alert::files`.
    pub key: String,
    pub suspicious: bool,
    /// L'original était connu : il vient d'être remplacé.
    pub known: bool,
}

/// shortcut: acteurs jamais oubliés ; à purger si un appelant suit chaque PID pendant des jours.
#[derive(Default)]
pub struct Engine {
    traps: HashSet<String>,
    before: HashMap<String, Profile>,
    actors: HashMap<String, Actor>,
    verdicts: VecDeque<(String, Vec<String>)>,
    /// Rempli si le dernier événement a conduit à lire un contenu.
    pub judged: Option<Judged>,
}

/// Windows ne distingue pas les majuscules : même fichier, même clé.
pub fn key(path: &Path) -> String {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()).to_string_lossy().into_owned();
    // Comme os.path.normcase : la casse ne compte que sous Windows.
    if cfg!(windows) { abs.to_lowercase() } else { abs }
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

impl Engine {
    pub fn new(traps: &[PathBuf]) -> Self {
        Engine { traps: traps.iter().map(|t| key(t)).collect(), ..Default::default() }
    }

    /// Empreinte initiale d'un dossier. Renvoie le nombre de fichiers lus.
    pub fn index(&mut self, root: &Path) -> usize {
        let (mut todo, mut n) = (vec![root.to_path_buf()], 0);
        while let Some(dir) = todo.pop() {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                // Liens et jonctions ne sont pas suivis.
                match entry.file_type() {
                    Ok(t) if t.is_dir() => todo.push(entry.path()),
                    Ok(t) if t.is_file() => {
                        if let Ok(p) = analyze(&entry.path(), false) {
                            self.before.insert(key(&entry.path()), p);
                            n += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        n
    }

    /// Empreinte de référence ; ne remplace jamais une empreinte déjà connue.
    pub fn learn(&mut self, path: &Path, profile: Profile) {
        self.before.entry(key(path)).or_insert(profile);
    }

    /// Le contenu actuel devient la référence.
    pub fn accept(&mut self, path: &Path) {
        if let Ok(p) = analyze(path, false) {
            self.before.insert(key(path), p);
        }
    }

    /// L'échantillon lu diffère de l'empreinte connue : le contenu a changé sans écriture signalée.
    pub fn changed(&self, path: &Path) -> bool {
        let Some(b) = self.before.get(&key(path)) else { return false };
        analyze(path, false)
            .is_ok_and(|p| p.size != b.size || p.format != b.format || p.entropy != b.entropy || p.uniform != b.uniform)
    }

    /// Dossier renommé : ses fichiers restent connus.
    pub fn folder_moved(&mut self, from: &Path, to: &Path) {
        let end = |p| key(p) + std::path::MAIN_SEPARATOR_STR;
        let (from, to) = (end(from), end(to));
        let moved: Vec<_> = self.before.extract_if(|k, _| k.starts_with(&from)).collect();
        self.before.extend(moved.into_iter().map(|(k, p)| (format!("{to}{}", &k[from.len()..]), p)));
    }

    /// Alerte close : on repart de zéro, empreintes gardées.
    pub fn reset(&mut self) {
        self.actors.clear();
    }

    pub fn handle(&mut self, ev: &Event) -> Option<Alert> {
        self.judged = None;
        let actor = ev.actor();
        let mut st = self.actors.remove(&actor).unwrap_or_default();
        // Réarmement : sans lui, une seule alerte rendrait Vigie muette.
        if st.alerted_at.is_some_and(|t| ev.ts - t > WINDOW_S) {
            st = Actor::default();
        }
        let finding = self.step(&mut st, ev);
        if finding.is_some() {
            st.alerted_at = Some(ev.ts);
        }
        self.actors.insert(actor.clone(), st);
        finding.map(|f| Alert {
            ts: ev.ts,
            actor,
            pid: ev.pid,
            process: ev.process.clone(),
            critical: f.critical,
            rule: f.rule,
            score: f.score,
            reasons: f.reasons,
            files: f.files,
        })
    }

    fn step(&mut self, st: &mut Actor, ev: &Event) -> Option<Finding> {
        let k = key(&ev.path);
        let trapped = self.traps.contains(&k) || ev.dest.as_ref().is_some_and(|d| self.traps.contains(&key(d)));
        if trapped && ev.op != Op::Read && st.alerted_at.is_none() {
            return Some(Finding {
                critical: true,
                rule: "fichier-piège modifié",
                score: 1.0,
                reasons: vec![format!("{:?} sur le fichier-piège {}", ev.op, file_name(&ev.path))],
                files: vec![k],
            });
        }
        match (ev.op, &ev.dest) {
            (Op::Read, _) => {
                if !self.before.contains_key(&k)
                    && let Ok(p) = analyze(&ev.path, false)
                {
                    self.before.insert(k, p);
                }
                return None;
            }
            (Op::Rename, Some(dest)) => {
                let (to, ext) = (key(dest), ext_of(dest));
                if to.starts_with(&k) && Format::from_ext(&ext).is_none() {
                    *st.added_ext.entry(ext).or_default() += 1;
                }
                let moved = self.before.remove(&k);
                if to != k && self.before.contains_key(&to) {
                    // Renommer par-dessus un original le détruit : le résultat est jugé comme une écriture.
                    let _ = self.judge_content(st, ev.ts, dest, to);
                } else if let Some(p) = moved {
                    self.before.insert(to, p);
                }
            }
            (Op::Delete, _) => {
                if self.before.contains_key(&k) {
                    st.deleted.insert(k, ev.ts);
                }
            }
            (Op::Create, _) if matches!(ext_of(&ev.path).as_str(), "txt" | "html" | "hta" | "url") => {
                let folder = Path::new(&k).parent().map(Path::to_path_buf).unwrap_or_default();
                st.notes.entry(file_name(&ev.path).to_lowercase()).or_default().insert(folder);
            }
            _ => self.judge_content(st, ev.ts, &ev.path, k)?,
        }
        self.decide(st, ev.ts)
    }

    /// Compare le contenu écrit à ce qu'il était. `None` : fichier illisible.
    fn judge_content(&mut self, st: &mut Actor, ts: f64, path: &Path, k: String) -> Option<()> {
        let now = analyze(path, true).ok()?;
        // Copie chiffrée « nom.ext.xyz » : l'original est « nom.ext ».
        let original = || k.rsplit_once('.').and_then(|(stem, _)| self.before.get(stem));
        let before = self.before.get(&k).or_else(original);
        let verdict = judge(&now, before);
        let has_before = before.is_some();

        if st.last_ts != 0.0 {
            let decay = 0.5_f64.powf((ts - st.last_ts).max(0.0) / HALF_LIFE_S);
            st.cumulative *= decay;
            st.cumulative_new *= decay;
        }
        st.last_ts = ts;
        while st.recent.front().is_some_and(|r| ts - r.0 > WINDOW_S) {
            st.recent.pop_front();
        }

        if verdict.score >= THRESHOLD {
            if st.suspicious.insert(k.clone()) {
                if self.before.contains_key(&k) {
                    st.cumulative += verdict.score;
                } else {
                    st.new_files.insert(k.clone());
                    st.cumulative_new += verdict.score;
                }
            }
            st.recent.push_back((ts, k.clone()));
        } else if !has_before && !st.suspicious.contains(&k) {
            self.before.insert(k.clone(), now); // nouveau fichier légitime : il devient la référence
        }
        if self.verdicts.len() == VERDICTS_KEPT {
            self.verdicts.pop_front();
        }
        self.judged = Some(Judged { key: k.clone(), suspicious: verdict.score >= THRESHOLD, known: has_before });
        self.verdicts.push_back((k, verdict.reasons));
        Some(())
    }

    fn decide(&self, st: &mut Actor, now: f64) -> Option<Finding> {
        if st.alerted_at.is_some() {
            return None;
        }
        // Un rançongiciel DÉTRUIT des originaux ; copier ou exporter n'en détruit aucun. Un fichier
        // nouveau ne compte donc qu'à hauteur des originaux supprimés.
        st.deleted.retain(|_, t| now - *t <= DELETED_S);
        let just_deleted = st.deleted.values().filter(|t| now - **t <= WINDOW_S).count();
        let recent: HashSet<&String> = st.recent.iter().map(|r| &r.1).collect();
        let new = recent.iter().filter(|k| st.new_files.contains(**k)).count();
        let hits = recent.len() - new + new.min(just_deleted);
        let cumulative = st.cumulative + st.cumulative_new.min(st.deleted.len() as f64);

        let mut context = Vec::new();
        if let Some((ext, n)) = st.added_ext.iter().max_by_key(|e| e.1).filter(|e| *e.1 >= EXT_REPEAT) {
            context.push(format!("extension .{ext} ajoutée à {n} fichiers"));
        }
        if let Some((note, dirs)) = st.notes.iter().find(|n| n.1.len() >= NOTE_FOLDERS) {
            context.push(format!("note « {note} » déposée dans {} dossiers", dirs.len()));
        }

        let (rule, score, why) = if hits >= WINDOW_FILES || (hits >= 2 && !context.is_empty()) {
            let why = format!("{hits} fichiers au contenu chiffré en {WINDOW_S:.0} s");
            ("chiffrement de masse", hits as f64 / WINDOW_FILES as f64, why)
        } else if cumulative >= SLOW_SCORE {
            let n = st.suspicious.len();
            let why = format!("chiffrement lent : {n} fichiers suspects (score cumulé {cumulative:.1})");
            ("chiffrement lent", cumulative / SLOW_SCORE, why)
        } else {
            return None;
        };
        Some(Finding {
            critical: false,
            rule,
            score: score.min(1.0),
            reasons: [vec![why], context, self.top_reasons(st)].concat(),
            files: st.suspicious.iter().cloned().collect(),
        })
    }

    fn top_reasons(&self, st: &Actor) -> Vec<String> {
        let mut count: BTreeMap<&String, usize> = BTreeMap::new();
        for r in self.verdicts.iter().filter(|v| st.suspicious.contains(&v.0)).flat_map(|v| &v.1) {
            *count.entry(r).or_default() += 1;
        }
        let mut top: Vec<_> = count.into_iter().collect();
        top.sort_by_key(|t| std::cmp::Reverse(t.1));
        top.iter().take(3).map(|(r, n)| format!("{r} (x{n})")).collect()
    }
}
