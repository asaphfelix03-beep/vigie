//! Ligne de commande du moteur : des objets JSON en entrée, un par ligne, autant en sortie.

use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use vigie_moteur::engine::{Engine, Event, Op};
use vigie_moteur::profile::analyze;
use vigie_moteur::rules::{THRESHOLD, judge};

const USAGE: &str = "\
vigie-moteur analyser   une ligne {\"path\": ..., \"before\": ...} par fichier -> un verdict par ligne
vigie-moteur flux       d'abord {\"index\": dossier, \"pieges\": [...]}, puis un événement par ligne :
                        {\"ts\", \"op\", \"path\", \"dest\", \"pid\", \"process\"} -> alerte, ou null";

fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        Some("analyser") => each_line(verdict),
        Some("flux") => flux(),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vigie-moteur : {e}");
            ExitCode::FAILURE
        }
    }
}

/// Une ligne invalide reçoit une erreur en réponse ; elle n'arrête pas le flux.
fn each_line(mut answer: impl FnMut(&Value) -> Result<Value, String>) -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().split(b'\n') {
        let reply = serde_json::from_slice(&line?).map_err(|e| e.to_string()).and_then(|v| answer(&v));
        writeln!(out, "{}", reply.unwrap_or_else(|e| json!({ "erreur": e })))?;
        out.flush()?;
    }
    Ok(())
}

fn path_of(v: &Value, name: &str) -> Option<PathBuf> {
    v[name].as_str().map(PathBuf::from)
}

fn verdict(v: &Value) -> Result<Value, String> {
    let path = path_of(v, "path").ok_or("« path » manquant")?;
    let now = analyze(&path, true).map_err(|e| e.to_string())?;
    let before = path_of(v, "before").map(|p| analyze(&p, false)).transpose().map_err(|e| format!("avant : {e}"))?;
    let r = judge(&now, before.as_ref());
    Ok(json!({
        "suspect": r.score >= THRESHOLD,
        "score": r.score,
        "raisons": r.reasons,
        "format": now.format.name(),
        "structure": now.structure,
        "profond": now.deep,
        "uniforme": now.uniform,
        "entropie": now.entropy,
        "archive_chiffree": now.inner_random,
        "mot_de_passe": now.inner_locked,
    }))
}

fn event(v: &Value) -> Result<Event, String> {
    Ok(Event {
        ts: v["ts"].as_f64().ok_or("« ts » manquant")?,
        op: match v["op"].as_str() {
            Some("read") => Op::Read,
            Some("create") => Op::Create,
            Some("write") => Op::Write,
            Some("rename") => Op::Rename,
            Some("delete") => Op::Delete,
            _ => return Err("« op » inconnu".into()),
        },
        path: path_of(v, "path").ok_or("« path » manquant")?,
        dest: path_of(v, "dest"),
        pid: v["pid"].as_u64().and_then(|p| u32::try_from(p).ok()),
        process: v["process"].as_str().map(str::to_owned),
    })
}

fn flux() -> io::Result<()> {
    let mut engine: Option<Engine> = None;
    each_line(|v| {
        let Some(engine) = &mut engine else {
            let traps = v["pieges"].as_array().into_iter().flatten();
            let traps: Vec<PathBuf> = traps.filter_map(|t| t.as_str()).map(PathBuf::from).collect();
            let mut e = Engine::new(&traps);
            let n = path_of(v, "index").map_or(0, |root| e.index(&root));
            engine = Some(e);
            return Ok(json!({ "indexes": n }));
        };
        Ok(engine.handle(&event(v)?).map_or(Value::Null, |a| {
            json!({
                "ts": a.ts, "actor": a.actor, "pid": a.pid, "process": a.process,
                "severity": if a.critical { "CRITICAL" } else { "HIGH" },
                "rule": a.rule, "score": a.score, "reasons": a.reasons, "files": a.files,
            })
        }))
    })
}
