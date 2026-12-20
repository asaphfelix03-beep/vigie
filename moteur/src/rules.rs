//! Verdict sur un fichier : des règles lisibles, chacune accompagnée de sa raison.

use crate::format::Format;
use crate::profile::Profile;

pub const THRESHOLD: f64 = 0.5;

#[derive(Clone, Debug, Default)]
pub struct Verdict {
    /// De 0 à 1 ; suspect à partir de `THRESHOLD`.
    pub score: f64,
    pub reasons: Vec<String>,
}

/// Le format réel a changé, vers autre chose qu'une archive. Un usage légitime garde le format
/// (édition) ou produit une archive (compression).
fn format_shift(before: &Profile, after: &Profile) -> bool {
    before.known() && after.format != before.format && !after.format.is_archive()
}

/// `before` : empreinte du même fichier avant modification, si elle est connue.
pub fn judge(p: &Profile, before: Option<&Profile>) -> Verdict {
    let mut score = 0.0;
    let mut reasons = Vec::new();
    let mut add = |points: f64, why: String| {
        score += points;
        reasons.push(why);
    };
    let name = p.format.name();
    let gain = before.map_or(0.0, |b| p.uniform - b.uniform);

    // Déjà aussi « aléatoire » avant : le contenu ne prouve rien.
    let was_random = before.is_some_and(|b| !format_shift(b, p) && b.uniform >= p.uniform - 0.2);
    // Même format, même taille, mais des blocs devenus aléatoires : chiffrement partiel. Inutile pour
    // les formats dont le contrôle d'intégrité couvre déjà tout le contenu.
    let gained = before.is_some_and(|b| {
        b.format == p.format
            && !p.format.is_self_checked()
            && p.size.abs_diff(b.size) as f64 <= 0.1 * b.size as f64
            && gain >= 0.12
    });
    // Compresser un fichier déjà aléatoire ne prouve rien non plus.
    let hidden = p.inner_random >= 0.5 && !before.is_some_and(|b| !b.known() && b.uniform >= 0.5);
    let legit = p.format.is_container() && p.structure == Some(true) && p.deep != Some(false) && !hidden && !gained;

    if let Some(b) = before.filter(|b| format_shift(b, p)) {
        add(0.5, format!("format réel modifié ({} -> {name})", b.format.name()));
    }
    if p.structure == Some(false) {
        if before.is_some_and(|b| b.structure == Some(true)) {
            add(0.35, "structure interne du format cassée".into());
        } else if p.known() {
            add(0.25, format!("{name} : structure incohérente"));
        }
    }
    if hidden {
        add(0.6, "archive valide dont le contenu est chiffré".into());
    }
    if gained {
        add(0.5, format!("{:.0} % des blocs devenus aléatoires", gain * 100.0));
    }
    if p.inner_locked && before.is_some_and(|b| !b.format.is_archive()) {
        add(0.9, "fichier remplacé par une archive protégée par mot de passe".into());
    }
    if p.deep == Some(false) && p.known() {
        let points = if p.structure == Some(false) { 0.25 } else { 0.5 };
        add(points, "contrôle d'intégrité interne en échec".into());
    }
    if p.uniform >= 0.15 && !legit && !was_random {
        add(0.35, format!("{:.0} % des blocs statistiquement aléatoires (chi²)", p.uniform * 100.0));
    }
    if p.format.is_never_uniform() && p.uniform > 0.0 {
        add(0.5, format!("bloc(s) aléatoire(s) dans un {name}, format jamais uniforme"));
    }
    // Un fichier vide, ou qui n'avait déjà pas d'en-tête, ne prouve rien.
    let headless = p.size == 0 || before.is_some_and(|b| !b.known() && b.ext == p.ext);
    if let (Some(e), Format::Unknown, false) = (p.expected, p.format, headless) {
        let points = if e == Format::Text { 0.35 } else { 0.5 };
        add(points, format!("extension .{} sans en-tête {}", p.ext, e.name()));
    }
    if p.base64 > 0.98 && p.entropy > 5.8 && p.printable > 0.98 {
        match before {
            Some(b) if b.base64 < 0.9 || b.entropy < 5.5 => {
                add(0.5, "fichier converti en Base64 à entropie maximale (masquage d'entropie)".into());
            }
            Some(_) => {}
            // Base64 légitime : .pem, .b64, pièces jointes... dont l'extension est textuelle.
            None => add(
                if p.ext == "txt" { 0.35 } else { 0.5 },
                "contenu entièrement Base64 à entropie maximale pour cet alphabet".into(),
            ),
        }
    }
    if !p.known() && p.uniform > 0.0 && !was_random {
        if p.uniform < 1.0 && p.min_block_entropy < 7.0 {
            let why = "blocs aléatoires mêlés à des blocs structurés, format inconnu (chiffrement partiel)";
            add(0.5, why.into());
        } else if p.uniform >= 0.15 {
            add(0.2, "données aléatoires sans format identifiable".into());
        }
    }
    if let Some(rise) = before.map(|b| p.entropy - b.entropy).filter(|&r| r > 1.0 && !legit) {
        add(0.15, format!("entropie +{rise:.1} bit/octet"));
    }
    if legit {
        add(-0.4, format!("{name} : structure interne vérifiée"));
    }
    Verdict { score: score.clamp(0.0, 1.0), reasons }
}
