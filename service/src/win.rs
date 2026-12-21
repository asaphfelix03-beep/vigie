//! Appels directs à Windows. Avec unix.rs, son équivalent ailleurs, le seul fichier où `unsafe` est permis.
#![allow(unsafe_code)]

use std::ffi::{OsString, c_void};
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND, FILETIME, HANDLE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetFinalPathNameByHandleW, QueryDosDeviceW};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, ENABLE_TRACE_PARAMETERS, ENABLE_TRACE_PARAMETERS_VERSION_2,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_FILTER_DESCRIPTOR, EVENT_FILTER_TYPE_EVENT_ID, EVENT_RECORD,
    EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, ProcessTrace, StartTraceW, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, IsProcessCritical, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};
use windows_sys::core::GUID;

// Sans équivalent documenté ; les débogueurs et Process Explorer s'en servent.
#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> i32;
    fn NtResumeProcess(process: HANDLE) -> i32;
}

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// Secondes depuis 1970, à partir du format de Windows (100 ns depuis 1601).
fn unix(ticks: i64) -> f64 {
    ticks as f64 / 1e7 - 11_644_473_600.0
}

fn check(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

// --- Journal des accès aux fichiers (ETW) ---------------------------------------------------

/// Un événement brut, tel que Windows le fournit.
pub struct Raw<'a> {
    pub id: u16,
    pub version: u8,
    pub pid: u32,
    pub ts: f64,
    pub data: &'a [u8],
}

/// Microsoft-Windows-Kernel-File
const PROVIDER: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const NAME_MAX: usize = 128;

#[repr(C)]
struct Properties {
    head: EVENT_TRACE_PROPERTIES,
    name: [u16; NAME_MAX],
}

impl Properties {
    fn new() -> Self {
        let mut head = EVENT_TRACE_PROPERTIES::default();
        head.Wnode.BufferSize = size_of::<Properties>() as u32;
        head.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        head.Wnode.ClientContext = 1; // horloge la plus précise
        head.BufferSize = 64; // Kio
        head.MinimumBuffers = 32;
        head.MaximumBuffers = 256;
        head.FlushTimer = 1;
        head.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        head.LoggerNameOffset = std::mem::offset_of!(Properties, name) as u32;
        Properties { head, name: [0; NAME_MAX] }
    }
}

struct Session {
    handle: CONTROLTRACE_HANDLE,
    name: Vec<u16>,
}

impl Session {
    fn control(&self, code: EVENT_TRACE_CONTROL) -> (u32, Properties) {
        let mut p = Properties::new();
        // SAFETY: `p` et `name` vivent pendant l'appel ; BufferSize décrit la taille réelle de `p`.
        let r = unsafe { ControlTraceW(self.handle, self.name.as_ptr(), &raw mut p.head, code) };
        (r, p)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.control(EVENT_TRACE_CONTROL_STOP);
    }
}

type Callback<'a> = &'a mut dyn FnMut(Raw<'_>);

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: Windows fournit un enregistrement valide pendant l'appel ; UserContext est le `Callback`
    // posé par `trace`, qui vit jusqu'au retour de ProcessTrace.
    unsafe {
        let r = &*record;
        if r.UserContext.is_null() || r.EventHeader.ProviderId.data1 != PROVIDER.data1 {
            return;
        }
        let data = if r.UserData.is_null() {
            &[][..]
        } else {
            std::slice::from_raw_parts(r.UserData.cast::<u8>(), usize::from(r.UserDataLength))
        };
        let h = &r.EventHeader;
        let raw = Raw {
            id: h.EventDescriptor.Id,
            version: h.EventDescriptor.Version,
            pid: h.ProcessId,
            ts: unix(h.TimeStamp),
            data,
        };
        let callback = &mut *r.UserContext.cast::<Callback>();
        // Une panique ne doit pas traverser le code de Windows.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| callback(raw)));
    }
}

/// Écoute le journal des fichiers jusqu'à ce que `stop` soit vrai. Exige les droits administrateur.
/// `lost` reçoit le nombre d'événements que Windows a dû abandonner.
pub fn trace(
    name: &str,
    ids: &[u16],
    keywords: u64,
    stop: &AtomicBool,
    lost: &AtomicU32,
    mut callback: Callback,
) -> io::Result<()> {
    let mut session = Session { handle: CONTROLTRACE_HANDLE { Value: 0 }, name: wide(name) };
    // Une session du même nom a pu survivre à un arrêt brutal.
    let (code, _) = session.control(EVENT_TRACE_CONTROL_STOP);
    if code != ERROR_WMI_INSTANCE_NOT_FOUND {
        check(code)?;
    }
    let mut p = Properties::new();
    // SAFETY: pointeurs valides pendant l'appel.
    let started = unsafe { StartTraceW(&raw mut session.handle, session.name.as_ptr(), &raw mut p.head) };
    if let Err(e) = check(started) {
        std::mem::forget(session); // rien à arrêter
        return Err(e);
    }

    // Filtre posé à la source : sans lui, chaque lecture du PC arriverait jusqu'ici.
    // Format : { FilterIn: u8, Reserved: u8, Count: u16, Events: [u16] }
    let filter: Vec<u16> = [1, ids.len() as u16].iter().chain(ids).copied().collect();
    let mut descriptor = EVENT_FILTER_DESCRIPTOR {
        Ptr: filter.as_ptr() as u64,
        Size: (filter.len() * 2) as u32,
        Type: EVENT_FILTER_TYPE_EVENT_ID,
    };
    let params = ENABLE_TRACE_PARAMETERS {
        Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
        EnableFilterDesc: &raw mut descriptor,
        FilterDescCount: 1,
        ..Default::default()
    };
    // SAFETY: `filter`, `descriptor` et `params` vivent pendant l'appel.
    check(unsafe {
        EnableTraceEx2(
            session.handle,
            &PROVIDER,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            255,
            keywords,
            0,
            0,
            &raw const params,
        )
    })?;

    let mut log = EVENT_TRACE_LOGFILEW {
        LoggerName: session.name.as_mut_ptr(),
        Context: (&raw mut callback).cast::<c_void>(),
        ..Default::default()
    };
    log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.Anonymous2.EventRecordCallback = Some(on_event);
    // SAFETY: `log`, le nom et `callback` vivent jusqu'au retour de ProcessTrace.
    let consumer = unsafe { OpenTraceW(&raw mut log) };
    if consumer.Value == u64::MAX {
        return Err(io::Error::last_os_error());
    }
    let finished = AtomicBool::new(false);
    let code = std::thread::scope(|s| {
        s.spawn(|| {
            // Sans cela, Windows garde les événements jusqu'à une seconde : autant de fichiers perdus.
            while !stop.load(Ordering::Relaxed) && !finished.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(20));
                let (code, p) = session.control(EVENT_TRACE_CONTROL_FLUSH);
                if code == ERROR_SUCCESS {
                    lost.store(p.head.EventsLost.saturating_add(p.head.RealTimeBuffersLost), Ordering::Relaxed);
                }
            }
            session.control(EVENT_TRACE_CONTROL_STOP); // fait revenir ProcessTrace
        });
        // SAFETY: `consumer` vient d'OpenTraceW ; bloque jusqu'à la fin de la session.
        let code = unsafe { ProcessTrace(&raw const consumer, 1, null(), null()) };
        finished.store(true, Ordering::Relaxed);
        code
    });
    // SAFETY: fermé une seule fois.
    unsafe { CloseTrace(consumer) };
    check(code)
}

// --- Programmes -----------------------------------------------------------------------------

/// Erreur renvoyée quand le programme n'existe plus.
pub const GONE: i32 = 87;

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

/// Un programme ouvert : tant que cette valeur existe, son numéro ne peut pas être réattribué.
pub struct Process {
    handle: HANDLE,
    pub pid: u32,
    pub started: f64,
    pub image: PathBuf,
}

// SAFETY: une poignée de processus s'utilise depuis n'importe quel fil.
unsafe impl Send for Process {}

impl Drop for Process {
    fn drop(&mut self) {
        // SAFETY: poignée obtenue par OpenProcess, fermée une seule fois.
        unsafe { CloseHandle(self.handle) };
    }
}

impl Process {
    pub fn open(pid: u32) -> io::Result<Self> {
        let access =
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
        // SAFETY: aucun pointeur ; le résultat est vérifié.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut p = Process { handle, pid, started: 0.0, image: PathBuf::new() };
        let mut t = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
        let [a, b, c, d] = &mut t;
        // SAFETY: quatre emplacements valides et distincts.
        if unsafe { GetProcessTimes(handle, a, b, c, d) } == 0 {
            return Err(io::Error::last_os_error());
        }
        p.started = unix((i64::from(t[0].dwHighDateTime) << 32) | i64::from(t[0].dwLowDateTime));
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        // SAFETY: `len` est la taille de `buf`.
        if unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &raw mut len) } != 0 {
            p.image = OsString::from_wide(&buf[..len as usize]).into();
        }
        Ok(p)
    }

    /// Windows s'arrête (écran bleu) si ce programme s'arrête.
    pub fn critical(&self) -> bool {
        let mut yes = 0;
        // SAFETY: poignée et pointeur valides. En cas d'échec, on suppose le pire.
        unsafe { IsProcessCritical(self.handle, &raw mut yes) == 0 || yes != 0 }
    }

    /// Le geler rendrait Windows inutilisable. En cas de doute, oui.
    pub fn protected(&self) -> bool {
        let (Ok(windows), Ok(system)) = (known_folder(&FOLDERID_Windows), known_folder(&FOLDERID_System)) else {
            return true;
        };
        let same = |p: PathBuf| p.as_os_str().eq_ignore_ascii_case(&self.image);
        same(windows.join("explorer.exe")) || PROTECTED.iter().any(|n| same(system.join(n)))
    }

    pub fn alive(&self) -> bool {
        // SAFETY: poignée valide, ouverte avec PROCESS_SYNCHRONIZE.
        unsafe { WaitForSingleObject(self.handle, 0) == WAIT_TIMEOUT }
    }

    pub fn suspend(&self) -> io::Result<()> {
        // SAFETY: poignée valide, ouverte avec PROCESS_SUSPEND_RESUME.
        nt(unsafe { NtSuspendProcess(self.handle) })
    }

    pub fn resume(&self) -> io::Result<()> {
        // SAFETY: idem.
        nt(unsafe { NtResumeProcess(self.handle) })
    }

    pub fn kill(&self) -> io::Result<()> {
        // SAFETY: poignée valide, ouverte avec PROCESS_TERMINATE.
        if unsafe { TerminateProcess(self.handle, 1) } == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

fn nt(status: i32) -> io::Result<()> {
    if status >= 0 { Ok(()) } else { Err(io::Error::other(format!("NTSTATUS {status:#x}"))) }
}

// --- Chemins --------------------------------------------------------------------------------

/// Hors ligne, ou à télécharger à l'ouverture ou à la lecture (OneDrive...).
const CLOUD: u32 = 0x1000 | 0x4_0000 | 0x40_0000;
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
/// FILE_FLAG_OPEN_REPARSE_POINT
const NO_FOLLOW: u32 = 0x0020_0000;

pub fn modified(m: &Metadata) -> u64 {
    m.last_write_time()
}

pub fn cloud(m: &Metadata) -> bool {
    m.file_attributes() & CLOUD != 0
}

/// Un vrai fichier, présent sur le disque.
pub fn ordinary(m: &Metadata) -> bool {
    m.file_attributes() & (CLOUD | DIRECTORY | REPARSE) == 0
}

/// Fichier que le propriétaire du dossier ne peut pas lire. Sous Windows, les droits viennent du dossier.
pub fn foreign(_: &Metadata, _: &Path) -> bool {
    false
}

/// Ouvre le lien lui-même, pas sa cible.
pub fn open_itself(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).custom_flags(NO_FOLLOW).open(path)
}

/// Correspondance entre noms internes et lettres : (`\Device\HarddiskVolume3`, `C:`).
pub fn devices() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for letter in 'A'..='Z' {
        let drive = format!("{letter}:");
        let mut buf = [0u16; 1024];
        // SAFETY: tampon valide, taille exacte.
        let n = unsafe { QueryDosDeviceW(wide(&drive).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n > 0 {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            out.push((String::from_utf16_lossy(&buf[..end]), drive));
        }
    }
    out
}

/// Retire le préfixe `\\?\` des chemins longs.
pub fn plain(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(s) if s.starts_with(r"\\?\UNC\") => PathBuf::from(format!(r"\\{}", &s[8..])),
        Some(s) => PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(s)),
        None => path.to_path_buf(),
    }
}

/// Emplacement réel d'un fichier ouvert, une fois tous les liens suivis.
pub fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 32_768];
    let handle = file.as_raw_handle().cast::<c_void>();
    // SAFETY: poignée valide tant que `file` existe ; taille exacte du tampon.
    let n = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(plain(Path::new(&OsString::from_wide(&buf[..n]))))
}

/// Octets libres sur le disque ; 0 si Windows ne répond pas : on ne remplit pas un disque inconnu.
pub fn free_space(path: &Path) -> u64 {
    let mut free = 0;
    // SAFETY: chemin terminé par zéro, `free` valide.
    unsafe { GetDiskFreeSpaceExW(wide(path).as_ptr(), &raw mut free, null_mut(), null_mut()) };
    free
}

/// Dossiers fixes de Windows, demandés au système et non aux variables d'environnement.
pub fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
    let mut p: *mut u16 = null_mut();
    // SAFETY: `p` reçoit une chaîne terminée par zéro, libérée ensuite dans tous les cas.
    unsafe {
        let r = SHGetKnownFolderPath(id, 0, null_mut(), &raw mut p);
        let out = if r == 0 && !p.is_null() {
            let len = (0..32_768).take_while(|&i| *p.add(i) != 0).count();
            Ok(OsString::from_wide(std::slice::from_raw_parts(p, len)).into())
        } else {
            Err(io::Error::other("dossier système introuvable"))
        };
        CoTaskMemFree(p.cast::<c_void>());
        out
    }
}

pub use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_System, FOLDERID_Windows,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spares_windows_only_at_its_real_place() {
        let mut p = Process::open(std::process::id()).unwrap();
        assert!(!p.protected());
        p.image = known_folder(&FOLDERID_System).unwrap().join("SVCHOST.EXE");
        assert!(p.protected());
        p.image = r"C:\Users\Ana\svchost.exe".into();
        assert!(!p.protected());
    }

    #[test]
    fn suspends_then_resumes_a_real_process() {
        // `ping` affiche une ligne par seconde : gelé, il ne termine pas.
        let mut child = std::process::Command::new("ping")
            .args(["-n", "2", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let p = Process::open(child.id()).unwrap();
        assert!(p.image.to_string_lossy().to_lowercase().ends_with("ping.exe"));
        assert!(!p.critical());
        p.suspend().unwrap();
        std::thread::sleep(Duration::from_millis(2500));
        assert!(p.alive(), "gelé, il aurait dû rester en vie");
        p.resume().unwrap();
        child.wait().unwrap();
        assert!(!p.alive());
    }

    #[test]
    fn real_location_of_a_file() {
        let f = File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(final_path(&f).unwrap().is_file());
        assert!(devices().iter().any(|d| d.1 == "C:" && d.0.starts_with(r"\Device\")));
        assert!(known_folder(&FOLDERID_ProgramFiles).unwrap().is_dir());
    }
}
