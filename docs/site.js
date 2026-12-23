// À chaque version : changer VERSION. Sans JavaScript, les liens mènent à la page des versions.
const VERSION = "v2.0.0-alpha.6";
const BASE = `https://github.com/asaphfelix03-beep/vigie/releases/download/${VERSION}/`;
for (const a of document.querySelectorAll("[data-fichier]")) a.href = BASE + a.dataset.fichier;

// Le bouton principal propose le paquet du système du visiteur. Un navigateur ne distingue pas les Mac
// à puce Apple des Mac Intel, et un téléphone n'en utilise aucun : le bouton mène alors aux paquets.
const agent = navigator.userAgent, bouton = document.querySelector(".bouton");
const systeme = /Windows/.test(agent) ? ["Windows", "Vigie-windows.zip"]
  : /Linux/.test(agent) && !/Android/.test(agent) ? ["Linux", "Vigie-linux.tar.gz"] : null;
if (systeme) { bouton.textContent = bouton.dataset.pour + systeme[0]; bouton.href = BASE + systeme[1]; }

// Un dessin par document de l'essai : 150, dont 18 chiffrés avant le gel (README, « Sur place »).
const TOTAL = 150, TOUCHES = 18, COL = 15, L = 46, H = 56, PX = 64, PY = 74;
let x = 7;
const hasard = () => (x = (x * 48271) % 2147483647) / 2147483647;
let s = "";
for (let i = 0; i < TOTAL; i++) {
  s += `<g transform="translate(${(i % COL) * PX} ${Math.floor(i / COL) * PY})"><path d="M0 0H33L46 13V56H0Z" fill="#F7FAFD"/><path d="M33 0V13H46Z" fill="#9DB7D3"/>`;
  const n = 3 + Math.floor(hasard() * 3);
  for (let k = 0; k < n; k++) s += `<rect x="7" y="${20 + k * 7}" width="${k === n - 1 ? 12 + hasard() * 14 : 32}" height="3" fill="#9DB7D3"/>`;
  if (i < TOUCHES) {
    s += `<g class="chiffre"><path d="M0 0H33L46 13V56H0Z" fill="#062B56"/>`;
    for (let a = 0; a < 7; a++) for (let b = 0; b < 8; b++)
      if (hasard() < .5 && !(a > 4 && b < 2)) s += `<rect x="${2 + a * 6}" y="${4 + b * 6}" width="6" height="6" fill="#FFD23F"/>`;
    s += "</g>";
  }
  s += "</g>";
}
const grille = document.querySelector(".grille");
grille.innerHTML = `<svg viewBox="0 0 ${(COL - 1) * PX + L} ${(TOTAL / COL - 1) * PY + H}" role="img" aria-label="${grille.dataset.texte}">${s}</svg>`;
if (!matchMedia("(prefers-reduced-motion: reduce)").matches)
  grille.querySelectorAll(".chiffre").forEach((g, i) =>
    g.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 60, delay: 500 + i * 90, fill: "backwards" }));
