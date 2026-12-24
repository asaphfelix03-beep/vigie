"""Application Vigie pour le grand public : une fenêtre, aucun terme technique, aucun droit spécial."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import queue
import re
import ssl
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.request
import webbrowser
import zlib
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__, guard as g, service
from .features import analyze
from .model import FileClassifier

BG, CARD, INK, MUTED = "#F4F5F7", "#FFFFFF", "#1B1F24", "#59636E"
GREEN, RED, AMBER, BLUE = "#1A7F37", "#B42318", "#9A6700", "#0B5CAD"
# Flux des versions publiées (alphas comprises). Pas l'API : 60 demandes par heure et par adresse IP,
# vite atteintes derrière une adresse partagée (entreprise, opérateur mobile).
RELEASES = "https://github.com/asaphfelix03-beep/vigie/releases.atom"
DOWNLOAD = "https://asaphfelix03-beep.github.io/vigie/"


def version_key(v: str) -> tuple[int, ...]:
    """« v2.0.0-alpha.6 » (étiquette GitHub) ou « 2.0.0a6 » : une version finale passe après ses alphas."""
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)(?:-?a(?:lpha)?\.?(\d+))?", v)
    if not m:
        return (0,)
    major, minor, patch, alpha = m.groups()
    return int(major), int(minor), int(patch), 0 if alpha else 1, int(alpha or 0)


# Certificats du système (macOS ; Debian, Ubuntu, Arch ; Fedora, RHEL ; openSUSE).
CA_FILES = ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem")


def tls_context() -> ssl.SSLContext:
    """Vérification HTTPS complète. Un Python empaqueté cherche ses certificats là où était la machine de
    construction, souvent absente chez l'utilisateur (Mac, Fedora...) : on ajoute ceux du système."""
    ctx = ssl.create_default_context()
    if sys.platform != "win32":  # Windows : magasin de certificats du système, déjà chargé
        ca = next((f for f in CA_FILES if os.path.isfile(f)), None)
        if ca:
            ctx.load_verify_locations(cafile=ca)
    return ctx


def latest_release(timeout: float = 10) -> str | None:
    """Étiquette de la dernière version publiée (les alphas comprises). Seul appel réseau de Vigie,
    et seulement quand l'utilisateur le demande : rien sur lui ni sur ses fichiers n'est envoyé."""
    req = urllib.request.Request(RELEASES, headers={"User-Agent": "Vigie"})
    with urllib.request.urlopen(req, timeout=timeout, context=tls_context()) as r:
        feed = r.read(1 << 20).decode("utf-8", "replace")
    return max(re.findall(r"/releases/tag/([\w.\-]+)", feed), key=version_key, default=None)


FONT = {"win32": "Segoe UI", "darwin": "Helvetica Neue"}.get(sys.platform, "DejaVu Sans")
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
ADVICE = (
    "1. Photographiez cet écran avec votre téléphone.\n"
    "2. Arrêtez l'ordinateur avec le bouton rouge : l'attaque s'arrête aussi.\n"
    "3. Débranchez le câble Internet, les disques et les clés USB.\n"
    "4. Avant de le rallumer, faites-vous aider : www.cybermalveillance.gouv.fr\n"
    "5. Ne payez pas la rançon : rien ne garantit de retrouver vos fichiers."
)
ADVICE_FROZEN = (
    "1. Photographiez cet écran avec votre téléphone.\n"
    "2. Débranchez le câble Internet ou coupez le Wi-Fi.\n"
    "3. Arrêtez définitivement le programme, puis récupérez vos fichiers.\n"
    "4. Faites-vous aider avant de réutiliser l'ordinateur : www.cybermalveillance.gouv.fr\n"
    "5. Ne payez pas la rançon : rien ne garantit de retrouver vos fichiers."
)


def size_text(n: int) -> str:
    for unit in ("octets", "Ko", "Mo"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} Go".replace(".", ",")


def count_text(n: int, one: str, many: str) -> str:
    return f"{n:,}".replace(",", "\u202f") + " " + (one if n < 2 else many)


def personal_folders() -> list[str]:
    """Documents, Images et Bureau, même déplacés (OneDrive, dossiers traduits sous Linux)."""
    if sys.platform != "win32":
        found = []
        for xdg, name in (("DOCUMENTS", "Documents"), ("PICTURES", "Pictures"), ("DESKTOP", "Desktop")):
            try:  # Linux : « Images », « Bureau »... selon la langue
                p = subprocess.run(["xdg-user-dir", xdg], capture_output=True, text=True, timeout=5).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                p = ""
            p = p if p and p != str(Path.home()) else str(Path.home() / name)
            if os.path.isdir(p) and p not in found:
                found.append(p)
        return found
    import winreg

    out = []
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                        r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
        for name in ("Personal", "My Pictures", "Desktop"):
            try:
                p = os.path.expandvars(winreg.QueryValueEx(k, name)[0])
            except OSError:
                continue
            if os.path.isdir(p) and p not in out:
                out.append(p)
    return out


def _launch_args() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "--reduit"]
    python = Path(sys.executable).with_name("pythonw.exe") if sys.platform == "win32" else Path(sys.executable)
    return [str(python), "-m", "vigie.app", "--reduit"]


def _launch_command() -> str:
    return " ".join(f'"{a}"' for a in _launch_args())


def _autostart_file() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "LaunchAgents" / "fr.vigie.app.plist"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "autostart" / "vigie.desktop"


def autostart(enable: bool | None = None) -> bool:
    """Lit (None) ou change le lancement à l'ouverture de session, pour cet utilisateur seulement."""
    if sys.platform != "win32":
        f = _autostart_file()
        if enable:
            f.parent.mkdir(parents=True, exist_ok=True)
            if sys.platform == "darwin":
                args = "".join(f"<string>{a}</string>" for a in _launch_args())
                f.write_text('<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>Label</key>'
                             f"<string>fr.vigie.app</string><key>ProgramArguments</key><array>{args}</array>"
                             "<key>RunAtLoad</key><true/></dict></plist>\n", encoding="utf-8")
            else:
                f.write_text(f"[Desktop Entry]\nType=Application\nName=Vigie\nExec={_launch_command()}\n", encoding="utf-8")
        elif enable is False:
            f.unlink(missing_ok=True)
        return f.is_file()
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
        if enable:
            winreg.SetValueEx(k, "Vigie", 0, winreg.REG_SZ, _launch_command())
        elif enable is False:
            try:
                winreg.DeleteValue(k, "Vigie")
            except FileNotFoundError:
                pass
        try:
            winreg.QueryValueEx(k, "Vigie")
            return True
        except FileNotFoundError:
            return False


class App(tk.Tk):
    def __init__(self, data_dir: Path, minimized: bool = False):
        super().__init__()
        self.data_dir = data_dir
        self.config_path = data_dir / "reglages.json"
        self.folders: list[str] = self._load()
        self.guard: g.Guard | service.ServiceGuard | None = None
        self.inbox: queue.Queue = queue.Queue()  # seul passage des fils de travail vers la fenêtre
        self.alert_win: tk.Toplevel | None = None
        self.busy = False

        self.title("Vigie")
        self.iconphoto(True, tk.PhotoImage(master=self, file=Path(__file__).with_name("icone.png")))
        self.configure(bg=BG)
        self.minsize(640, 560)
        self.protocol("WM_DELETE_WINDOW", self._close)
        ttk.Style(self).configure("TCheckbutton", background=BG, font=(FONT, 10))
        self._build()
        self._restart_guard()
        self._refresh()
        self._next = self.after(150, self._pump)
        if minimized:
            self.iconify()

    # ------------------------------------------------------------- réglages
    def _load(self) -> list[str]:
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
            return [f for f in data["dossiers"] if isinstance(f, str)]
        except (OSError, ValueError, KeyError, TypeError):
            return []

    def _save(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps({"dossiers": self.folders}, ensure_ascii=False), encoding="utf-8")

    # ------------------------------------------------------------- fenêtre
    def _button(self, parent, text, command, primary=False, color=BLUE):
        b = tk.Button(parent, text=text, command=command, font=(FONT, 10, "bold" if primary else "normal"),
                      padx=14, pady=8, cursor="hand2", relief="flat", bd=0, highlightthickness=2,
                      highlightbackground=color if primary else "#D0D7DE", highlightcolor=INK,
                      bg=color if primary else "#E1E6EC", fg="white" if primary else INK,
                      activebackground=INK if primary else "#CDD5DE", activeforeground="white" if primary else INK)
        b.bind("<Return>", lambda e: b.invoke())
        return b

    def _label(self, parent, text="", size=10, bold=False, color=INK, wrap=640, **kw):
        text = text.replace(" :", "\u00a0:").replace(" ?", "\u00a0?")  # pas de « : » seul en début de ligne
        return tk.Label(parent, text=text, font=(FONT, size, "bold" if bold else "normal"), fg=color,
                        bg=parent["bg"], justify="left", anchor="w", wraplength=wrap, **kw)

    def _build(self) -> None:
        self.status = tk.Frame(self, bg=MUTED, padx=24, pady=20)
        self.status.pack(fill="x")
        self.status_title = tk.Label(self.status, font=(FONT, 18, "bold"), fg="white", anchor="w", justify="left")
        self.status_text = tk.Label(self.status, font=(FONT, 10), fg="white", anchor="w", justify="left", wraplength=660)
        self.status_title.pack(fill="x")
        self.status_text.pack(fill="x", pady=(4, 0))

        body = tk.Frame(self, bg=BG, padx=24, pady=18)
        body.pack(fill="both", expand=True)
        self._label(body, "Dossiers protégés", 12, True).pack(fill="x")
        self.list_frame = tk.Frame(body, bg=BG)
        self.list_frame.pack(fill="x", pady=(8, 8))
        row = tk.Frame(body, bg=BG)
        row.pack(fill="x")
        self.quick = self._button(row, "Protéger Documents, Images et Bureau", self._add_personal, primary=True)
        self.add = self._button(row, "Ajouter un dossier…", self._add_folder)

        self._label(body, "Outils", 12, True).pack(fill="x", pady=(22, 8))
        row2 = tk.Frame(body, bg=BG)
        row2.pack(fill="x")
        self._button(row2, "Vérifier un fichier…", self._check_file).pack(side="left", padx=(0, 10))
        self.recover_btn = self._button(row2, "Récupérer mes fichiers…", self._recover)
        self.recover_btn.pack(side="left")
        self.strong_row = tk.Frame(body, bg=BG)  # ligne à part : le libellé est long
        self.strong_row.pack(fill="x", pady=(10, 0))
        self.strong_btn = self._button(self.strong_row, "", self._toggle_service)
        self.message = self._label(body, "", 10)
        self.message.pack(fill="x", pady=(14, 0))

        foot = tk.Frame(self, bg=BG, padx=24, pady=14)
        foot.pack(fill="x", side="bottom", before=body)  # toujours visible, même fenêtre réduite en hauteur
        self.auto_var = tk.BooleanVar(value=autostart())
        ttk.Checkbutton(foot, text="Lancer Vigie à l'ouverture de session", variable=self.auto_var,
                        command=lambda: self.auto_var.set(autostart(self.auto_var.get()))).pack(anchor="w")
        self._label(foot, "Vigie complète votre antivirus, il ne le remplace pas. Gardez aussi une copie de vos fichiers "
                          "sur un disque débranché : c'est la seule qu'un pirate ne peut pas atteindre.",
                    9, color=MUTED, wrap=660).pack(fill="x", pady=(8, 0))
        about = tk.Frame(foot, bg=BG)
        about.pack(fill="x", pady=(8, 0))
        self._label(about, f"Version {__version__.replace('a', '-alpha.')}", 9, color=MUTED, wrap=0).pack(side="left")
        tk.Button(about, text="Vérifier les mises à jour", command=self._check_updates, font=(FONT, 9, "underline"),
                  relief="flat", bd=0, bg=BG, fg=BLUE, activebackground=BG, activeforeground=INK,
                  cursor="hand2").pack(side="left", padx=(12, 0))

    def _refresh(self) -> None:
        for w in self.list_frame.winfo_children():
            w.destroy()
        if not self.folders:
            self._label(self.list_frame, "Aucun pour l'instant. Choisissez ce que Vigie doit surveiller. "
                                         "Il gardera une copie de secours de chaque fichier.", color=MUTED).pack(fill="x")
        for f in self.folders:
            r = tk.Frame(self.list_frame, bg=CARD, padx=12, pady=4)
            r.pack(fill="x", pady=2)
            tk.Button(r, text="Retirer", command=lambda f=f: self._remove(f), font=(FONT, 9), relief="flat", bd=0,
                      bg=CARD, fg=BLUE, cursor="hand2", highlightthickness=1, highlightbackground=CARD,
                      highlightcolor=BLUE).pack(side="right")
            self._label(r, f, wrap=520).pack(side="left", fill="x")
        self.quick.pack_forget()
        self.add.pack_forget()
        if not self.folders:
            self.quick.pack(side="left", padx=(0, 10))
        self.add.pack(side="left")
        self.strong_btn.pack_forget()
        if self.folders and service.binary():
            self.strong_btn.configure(text="Protection renforcée : désactiver" if service.installed()
                                      else "Activer la protection renforcée…")
            self.strong_btn.pack(side="left")

    def _set_status(self, color, title, text) -> None:
        for w in (self.status, self.status_title, self.status_text):
            w.configure(bg=color)
        self.status_title.configure(text=title)
        self.status_text.configure(text=text)

    def _tick(self) -> None:
        gd = self.guard
        if gd is None:
            return self._set_status(MUTED, "Vos fichiers ne sont pas protégés", "Choisissez un dossier pour commencer.")
        gd.refresh()
        if gd.alert:
            stopped = isinstance(gd, service.ServiceGuard) and not gd.programs("refusé", "protégé") and gd.programs("gelé", "arrêté")
            return self._set_status(RED, "Attaque bloquée" if stopped else "Attaque possible en cours",
                                    "Suivez les consignes de la fenêtre d'alerte.")
        n, used = gd.stats()
        if gd.errors:
            return self._set_status(AMBER, "Protection incomplète", gd.errors[-1])
        copies = f"{count_text(n, 'copie de secours', 'copies de secours')} ({size_text(used)})"
        if gd.scanning:
            return self._set_status(BLUE, "Préparation de la protection…",
                                    f"Vigie surveille déjà. Il copie encore vos fichiers : {copies}.")
        missed = dict(gd.not_copied)
        text = f"Vigie surveille en continu. {copies}."
        if isinstance(gd, service.ServiceGuard):
            text = f"Protection renforcée active : un programme qui bloque vos fichiers est arrêté aussitôt. {copies}."
        if missed.get("plein"):
            text += " Il n'y a plus assez de place sur le disque pour copier les autres fichiers."
        elif missed:
            text += " Non copiés : " + ", ".join(f"{v} ({k})" for k, v in missed.items()) + "."
        self._set_status(AMBER if missed.get("plein") else GREEN, "Vos fichiers sont surveillés", text)

    def _pump(self) -> None:
        try:
            while True:
                fn, args = self.inbox.get_nowait()
                fn(*args)
        except queue.Empty:
            pass
        self._tick()
        self._next = self.after(400, self._pump)

    def destroy(self) -> None:
        self.after_cancel(self._next)
        super().destroy()

    def _post(self, fn, *args) -> None:
        self.inbox.put((fn, args))

    # ------------------------------------------------------------- protection
    def _restart_guard(self) -> None:
        old, self.guard = self.guard, None
        if old:
            old.stop()
        if self.folders and service.installed():
            self.guard = service.ServiceGuard(lambda a: self._post(self._show_alert))
        elif self.folders:
            self.guard = g.Guard(self.folders, self.data_dir, lambda a: self._post(self._show_alert))
            self.guard.start()

    def _change_folders(self, folders: list[str]) -> None:
        if self.busy or (self.guard and self.guard.alert):
            return
        if not service.installed():
            return self._use_folders(folders)
        # La liste du service n'est modifiable qu'en administrateur.
        if folders:
            self._admin(lambda: service.install(folders), lambda: self._use_folders(folders))
        else:
            self._admin(lambda: service.run_as_admin("desinstaller"), lambda: self._use_folders(folders))

    def _use_folders(self, folders: list[str]) -> None:
        self.folders = folders
        self._save()
        self._refresh()
        self._restart_guard()

    def _admin(self, action, then) -> None:
        """Action demandant l'accord du système, sans bloquer la fenêtre."""
        if self.busy:
            return
        self.busy = True
        self._say(("Répondez « Oui » à la fenêtre de Windows." if sys.platform == "win32" else
                   "Tapez le mot de passe de votre ordinateur dans la fenêtre qui s'ouvre.") + " Cela peut prendre une minute.")

        def work():
            try:
                result = action()
            except Exception:  # la fenêtre doit toujours dire ce qui s'est passé
                result = "échec"
            self._post(done, result)

        def done(result):
            self.busy = False
            self._say({"ok": "C'est fait.", "refusé": "Rien n'a changé : vous n'avez pas donné votre accord.",
                       "échec": "Cette action n'a pas abouti. Redémarrez l'ordinateur, puis réessayez."}
                      .get(result, f"Cette action n'a pas abouti. {result}"),
                      GREEN if result == "ok" else AMBER)
            if result == "ok":
                then()

        threading.Thread(target=work, daemon=True).start()

    def _toggle_service(self) -> None:
        if self.guard and self.guard.alert:
            return
        if service.installed():
            if messagebox.askyesno("Vigie", "Désactiver la protection renforcée ?\n\nVigie surveillera encore vos dossiers, mais "
                                            "ne pourra plus arrêter un programme. Les copies déjà faites sont conservées.", parent=self):
                self._admin(lambda: service.run_as_admin("desinstaller"), lambda: self._use_folders(self.folders))
        elif messagebox.askyesno(
                "Vigie", "La protection renforcée arrête elle-même le programme qui bloque vos fichiers, et range les copies "
                         "de secours là où il ne peut pas les effacer. Elle fonctionne même quand cette fenêtre est fermée.\n\n"
                         "Votre ordinateur va demander votre accord, car elle s'installe pour tout l'ordinateur. Vigie se lancera aussi au "
                         "démarrage, pour pouvoir vous prévenir.\n\nContinuer ?", parent=self):
            self._admin(lambda: service.install(self.folders), self._service_ready)

    def _service_ready(self) -> None:
        self.auto_var.set(autostart(True))
        self._use_folders(self.folders)
        if sys.platform == "darwin" and self.guard and self.guard.errors:
            # macOS n'accorde l'accès aux fichiers que dans ses réglages, à la main.
            messagebox.showinfo("Vigie", self.guard.errors[-1], parent=self)
            subprocess.run(["/usr/bin/open", "-R", str(service.PROGRAM)])
            subprocess.run(["/usr/bin/open", "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"])

    def _add(self, paths: list[str]) -> None:
        new = list(self.folders)
        for p in map(os.path.normpath, paths):
            why = g.folder_problem(p, self.data_dir)
            if why:
                messagebox.showwarning("Vigie", why, parent=self)
            elif not any(p == f or p.startswith(f + os.sep) for f in new):
                new = [f for f in new if not f.startswith(p + os.sep)] + [p]
        if new != self.folders:
            self._change_folders(new)

    def _add_personal(self) -> None:
        self._add(personal_folders())

    def _add_folder(self) -> None:
        p = filedialog.askdirectory(parent=self, title="Quel dossier protéger ?")
        if p:
            self._add([p])

    def _remove(self, folder: str) -> None:
        if messagebox.askyesno("Vigie", f"Ne plus protéger ce dossier ?\n\n{folder}", parent=self):
            self._change_folders([f for f in self.folders if f != folder])

    # ------------------------------------------------------------- outils
    def _check_updates(self) -> None:
        self._say("Recherche d'une nouvelle version…", MUTED)

        def work():
            try:
                tag, ok = latest_release(), True
            except (OSError, ValueError, KeyError, TypeError):  # hors ligne, GitHub indisponible, réponse inattendue
                tag, ok = None, False
            self._post(self._updates_found, ok, tag)

        threading.Thread(target=work, daemon=True).start()

    def _updates_found(self, ok: bool, tag: str | None) -> None:
        if ok and tag and version_key(tag) > version_key(__version__):
            self._say(f"Nouvelle version disponible : {tag}.", BLUE)
            if messagebox.askyesno("Vigie", f"Une nouvelle version de Vigie est disponible ({tag}).\n\n"
                                            "Ouvrir la page de téléchargement ?", parent=self):
                webbrowser.open(DOWNLOAD)
        elif ok:
            self._say("Vous avez la dernière version de Vigie.", GREEN)
        else:
            self._say("Impossible de joindre GitHub pour l'instant.", AMBER)
            if messagebox.askyesno("Vigie", "Impossible de vérifier depuis l'application.\n\n"
                                            "Ouvrir la page de téléchargement dans le navigateur ?", parent=self):
                webbrowser.open(DOWNLOAD)

    def _say(self, text: str, color=INK) -> None:
        self.message.configure(text=text, fg=color)

    def _check_file(self) -> None:
        path = filedialog.askopenfilename(parent=self, title="Quel fichier vérifier ?")
        if not path:
            return
        prof = None if g.is_cloud_only(path) else analyze(path)
        level, title, text = g.explain(prof, FileClassifier(use_ml=False).verdict(prof) if prof else None)
        self._say(f"{Path(path).name} : {title}.\n{text}", {"ok": GREEN, "alerte": RED}.get(level, AMBER))

    def _recover(self) -> None:
        if not self.guard:
            return messagebox.showinfo("Vigie", "Vigie ne protège encore aucun dossier : il n'a pas de copie à vous rendre.",
                                       parent=self)
        if self.busy:
            return
        base = filedialog.askdirectory(parent=self, title="Où déposer les fichiers récupérés ?")
        if not base:
            return
        dest = Path(base) / time.strftime("Fichiers récupérés par Vigie %Y-%m-%d %Hh%M")
        self.busy = True
        self._say("Recherche des fichiers abîmés ou disparus…")
        gd = self.guard

        def work():
            try:
                ok, failed = gd.recover(dest, lambda step, i, n: i % 20 == 0 and self._post(self._say, f"{step} : {i} sur {n}"))
                self._post(self._recovered, dest, ok, failed)
            except Exception as e:  # la fenêtre doit toujours dire ce qui s'est passé
                self._post(self._recovered, dest, 0, [str(e)])

        threading.Thread(target=work, daemon=True).start()

    def _recovered(self, dest: Path, ok: int, failed: list[str]) -> None:
        self.busy = False
        if not ok and not failed:
            return self._say("Aucun fichier abîmé ou disparu : il n'y a rien à récupérer.", GREEN)
        text = f"{count_text(ok, 'fichier récupéré', 'fichiers récupérés')} dans :\n{dest}\nVos fichiers actuels n'ont pas été touchés."
        if failed:
            text += f"\n{count_text(len(failed), 'fichier non récupéré', 'fichiers non récupérés')}, par exemple : {failed[0]}"
        self._say(text, AMBER if failed else GREEN)
        if ok:
            open_folder(dest)

    # ------------------------------------------------------------- alerte
    def _show_alert(self) -> None:
        gd = self.guard
        if gd is None or gd.alert is None:
            return
        if self.alert_win is not None and self.alert_win.winfo_exists():
            return
        n = gd.touched
        strong = isinstance(gd, service.ServiceGuard)
        loose = strong and gd.programs("refusé", "protégé")
        stopped = strong and not loose and gd.programs("gelé", "arrêté")
        w = self.alert_win = tk.Toplevel(self, bg=CARD)
        w.title("Vigie : attaque possible")
        w.attributes("-topmost", True)
        w.protocol("WM_DELETE_WINDOW", lambda: None)  # se ferme par une réponse, pas par mégarde
        head = tk.Frame(w, bg=RED, padx=24, pady=18)
        head.pack(fill="x")
        self._label(head, "Vigie a arrêté un programme qui bloquait vos fichiers" if stopped else
                    "Vos fichiers sont peut-être en train d'être bloqués", 16, True, "white", 560).pack(fill="x")
        self._label(head, f"{count_text(n, 'fichier vient', 'fichiers viennent')} de devenir illisible{'s' if n > 1 else ''}. "
                          "C'est ce que fait un rançongiciel : un programme qui bloque vos fichiers pour réclamer de l'argent.",
                    10, color="white", wrap=560).pack(fill="x", pady=(6, 0))
        body = tk.Frame(w, bg=CARD, padx=24, pady=16)
        body.pack(fill="both")
        self._label(body, "À faire maintenant, dans cet ordre", 11, True, wrap=560).pack(fill="x")
        if strong and gd.state.get("programmes"):
            names = [f"{'arrêté' if x in ('gelé', 'arrêté') else 'non arrêté'} : {', '.join(sorted(set(gd.programs(x))))}"
                     for x in ("gelé", "arrêté", "refusé", "protégé") if gd.programs(x)]
            self._label(body, "Programme " + " ; ".join(names), 10, color=MUTED, wrap=560).pack(fill="x", pady=(6, 0))
        self._label(body, ADVICE_FROZEN if stopped else ADVICE, wrap=560).pack(fill="x", pady=(6, 10))
        self._label(body, "Fichiers touchés : " + ", ".join(os.path.basename(f) for f in gd.alert.files[:4])
                    + ("…" if n > 4 else ""), 9, color=MUTED, wrap=560).pack(fill="x")
        hib = g.can_hibernate()
        if stopped:
            self._button(body, "Arrêter définitivement ce programme", lambda: self._admin(
                lambda: service.run_as_admin("terminer"), lambda: self._say("Programme arrêté. Récupérez maintenant vos fichiers.")),
                True, RED).pack(fill="x")
            row = tk.Frame(body, bg=CARD)
            row.pack(fill="x", pady=(10, 0))
            self._button(row, "Récupérer mes fichiers…", self._recover).pack(side="left")
            self._button(row, "J'ai terminé, reprendre la surveillance", self._over).pack(side="right")
        self._label(body, "Veille prolongée : votre travail ouvert est conservé. Rallumé, l'ordinateur peut reprendre l'attaque."
                    if hib else "Extinction complète : le travail non enregistré sera perdu.", 9, color=MUTED,
                    wrap=560).pack(fill="x", pady=(4, 12))
        self._button(body, "Arrêter l'ordinateur tout de suite", lambda: self._halt(hib), not stopped, RED).pack(fill="x")
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x", pady=(10, 0))
        self._button(row, "C'était moi, tout va bien", self._dismiss).pack(side="left")
        self._button(row, "Voir Vigie", lambda: (self.deiconify(), w.attributes("-topmost", False), self.lift())).pack(side="right")
        self.bell()
        w.lift()
        w.focus_force()

    def _halt(self, hibernate: bool) -> None:
        if not g.halt_computer(hibernate):
            messagebox.showerror("Vigie", "L'ordinateur a refusé. Maintenez le bouton marche/arrêt de l'ordinateur "
                                          "appuyé pendant dix secondes.", parent=self.alert_win)

    def _dismiss(self) -> None:
        if not messagebox.askyesno("Vigie", "Avez-vous vous-même modifié ou protégé ces fichiers à l'instant ?\n\n"
                                            "En cas de doute, répondez Non.", parent=self.alert_win, default="no"):
            return
        if isinstance(self.guard, service.ServiceGuard):
            return self._admin(lambda: service.run_as_admin("normal"), self.alert_win.destroy)
        if self.guard:
            self.guard.dismiss()
        if self.alert_win:
            self.alert_win.destroy()

    def _over(self) -> None:
        if messagebox.askyesno("Vigie", "Avez-vous récupéré vos fichiers ?\n\nLe programme en cause sera arrêté définitivement et "
                                        "Vigie recommencera à copier vos fichiers.", parent=self.alert_win, default="no"):
            self._admin(lambda: service.run_as_admin("fini"), self.alert_win.destroy)

    def _close(self) -> None:
        if self.guard is None:
            return self.destroy()
        what = ("Vos fichiers restent protégés, mais Vigie ne pourra plus vous prévenir.\n\n"
                "Oui : garder la fenêtre réduite\nNon : fermer") if isinstance(self.guard, service.ServiceGuard) else (
                "Si vous fermez Vigie, vos fichiers ne seront plus surveillés.\n\n"
                "Oui : continuer en arrière-plan (fenêtre réduite)\nNon : fermer et arrêter la protection")
        answer = messagebox.askyesnocancel("Vigie", what, parent=self)
        if answer:
            self.iconify()
        elif answer is False:
            self.guard.stop()
            self.destroy()


def open_folder(path: Path) -> None:
    if sys.platform == "win32":
        os.startfile(path)
    else:
        subprocess.Popen(["/usr/bin/open" if sys.platform == "darwin" else "xdg-open", str(path)])


def default_data_dir() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Vigie"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Vigie"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "vigie"


def _already_running(data: Path) -> bool:
    """Deux Vigie sur les mêmes copies se gêneraient. Le verrou tombe avec le processus."""
    global _lock
    if sys.platform == "win32":
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
        name = f"Vigie-{zlib.crc32(os.path.abspath(data).lower().encode())}"
        _lock = ctypes.WinDLL("kernel32", use_last_error=True).CreateMutexW(None, False, name)
        return bool(_lock) and ctypes.get_last_error() == 183
    import fcntl

    data.mkdir(parents=True, exist_ok=True)
    _lock = open(data / "verrou", "w")
    try:
        fcntl.flock(_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return False
    except OSError:
        return True


_lock = None


def restore_library_path(env=os.environ) -> None:
    """Paquet Linux (PyInstaller) : LD_LIBRARY_PATH pointe vers nos bibliothèques. Le navigateur et le
    gestionnaire de fichiers lancés par Vigie en hériteraient et pourraient planter : on leur rend l'original."""
    if not (getattr(sys, "frozen", False) and sys.platform.startswith("linux")):
        return
    orig = env.pop("LD_LIBRARY_PATH_ORIG", None)
    if orig is None:
        env.pop("LD_LIBRARY_PATH", None)
    else:
        env["LD_LIBRARY_PATH"] = orig


def main() -> None:
    restore_library_path()  # Vigie lui-même a déjà chargé les siennes au démarrage
    ap = argparse.ArgumentParser(prog="vigie-app")
    ap.add_argument("--reduit", action="store_true", help="démarrer fenêtre réduite")
    ap.add_argument("--donnees", type=Path, default=default_data_dir(),
                    help="dossier des réglages et des copies de secours")
    ap.add_argument("--essai-maj", type=Path, help=argparse.SUPPRESS)  # CI : le paquet construit, sans fenêtre
    a = ap.parse_args()
    if a.essai_maj:
        try:
            tag = latest_release()
        except Exception as e:  # noqa: BLE001 : paquet sans console, l'erreur va dans le fichier
            tag = f"erreur : {e!r}"
        a.essai_maj.write_text(f"{tag}\nLD_LIBRARY_PATH={os.environ.get('LD_LIBRARY_PATH', '')}\n", encoding="utf-8")
        return
    if _already_running(a.donnees):
        root = tk.Tk()
        root.withdraw()
        messagebox.showinfo("Vigie", "Vigie est déjà ouvert. Regardez dans la barre des tâches.")
        return
    App(a.donnees, a.reduit).mainloop()


if __name__ == "__main__":
    main()
