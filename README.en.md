# Vigie

[![tests](https://github.com/asaphfelix03-beep/vigie/actions/workflows/tests.yml/badge.svg)](https://github.com/asaphfelix03-beep/vigie/actions/workflows/tests.yml)
[![release](https://img.shields.io/github/v/release/asaphfelix03-beep/vigie?include_prereleases&label=release)](https://github.com/asaphfelix03-beep/vigie/releases)
![Windows · Linux · macOS](https://img.shields.io/badge/Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-0b6bcb)
[![MIT licence](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

[Français](README.md) · **English** · [Website](https://asaphfelix03-beep.github.io/vigie/en/)

**Vigie notices when a program is encrypting your files, freezes that program, and helps you get the
files back.** Free, open source, nothing about you or your files leaves the computer.

<p align="center"><img src="docs/affiche/apercu-en.png" width="85%" alt="150 documents, 18 of them encrypted before Vigie froze the program"></p>

Vigie is an alpha version. It does not replace an antivirus or an offline backup. The interface and
the detailed documentation are in French for now;
[help with an English interface is welcome](https://github.com/asaphfelix03-beep/vigie/issues).

**[Download Vigie](https://asaphfelix03-beep.github.io/vigie/en/)** · If Vigie is useful to you, a ⭐ at the top of this page helps others find it.

## Why another detector

| Common limit | What Vigie does |
|---|---|
| "Random-looking" (high entropy) files are flagged, but photos and archives always look random | Checks whether the file is **still valid in its own format**: checksums, internal references, trailers |
| Recent ransomware encrypts only parts of each file | Tests 32 blocks per file and compares the file with its **previous state** |
| An alert alone leaves the program running | An optional service **freezes the process** that is encrypting |
| Error rates are rarely published | Every measurement and known bypass is in this repository |

## Install

Download a package from [Releases](https://github.com/asaphfelix03-beep/vigie/releases). Python is not needed.

| System | File | Start | Freezes the program |
|---|---|---|---|
| Windows 10 and 11 | `Vigie-windows.zip` | unzip, open `Vigie.exe` | yes |
| Linux (x86-64) | `Vigie-linux.tar.gz` | `tar xzf Vigie-linux.tar.gz && ./Vigie/Vigie` | with systemd and Linux 5.17 or later |
| macOS, Apple silicon | `Vigie-macos.zip` | unzip, right-click `Vigie`, "Open" | macOS 13 or later, needs Full Disk Access |
| macOS, Intel | `Vigie-macos-intel.zip` | same | same |

The programs are not signed yet, so your system will ask for confirmation. Compare the file hash with
`SHA256SUMS.txt`. Since alpha.5, each package also carries a GitHub attestation:
`gh attestation verify Vigie-windows.zip --repo asaphfelix03-beep/vigie` proves it was built by GitHub
Actions from this repository. See the [Code signing policy](docs/SIGNATURE.md). From source, on any system: `pip install .` then `vigie-app`.

**Updating**: the « Vérifier les mises à jour » (check for updates) button at the bottom of the window tells
you when a newer version exists (since alpha.6). Download it and replace the old folder: settings and backup
copies are kept.

In the app, « Protéger Documents, Images et Bureau » protects your Documents, Pictures and Desktop.
« Activer la protection renforcée… » installs the service that freezes programs; it asks for
administrator rights once.

## How it performs

**Files encrypted by 30 real ransomware families** (public NapierOne corpus). Files only: no real
sample was executed.

| | Result |
|---|---|
| Encrypted files recognised, original unknown | **1,132 of 1,156** (97.9 %) |
| Encrypted files recognised, original known | **770 of 771** |
| Healthy files never seen before, wrongly flagged | **3 of 977** (0.3 %) |

**Freeze trials** on fresh machines, with simulated ransomware that handles about one file per
millisecond. Files touched out of 150 before the freeze, one run per cell:

| Way of encrypting | Linux | macOS | Windows |
|---|---|---|---|
| In place | 3 | 11 | 47 |
| Encrypted copy, original deleted | 12 | 22 | 49 |
| Temporary file replacing the original | 3 | 30 | 38 |
| Memory mapping | 36 | 14 | 150 |
| Files never closed | 150 | 150 | 150 |
| Attack split between 4 programs | 60 | 150 | 150 |
| Normal use (control) | no freeze | no freeze | no freeze |

Every attacking program was frozen and no other. When the freeze comes late, the backup copies are what
saves the files: after a real installation, every touched file was recovered on Linux and macOS. On a
Windows 11 PC, the in-place attack was frozen after 18 files.

## How it works

1. **Content**: entropy and χ² on 32 blocks, plus the internal structure of PDF, Office, image and
   archive files.
2. **Before and after**: a JPEG that became text, blocks that became random.
3. **Behaviour**: several originals destroyed within a minute, or a cumulative score for slow attacks.
4. **Response**: alert, freeze, and backup copies that ordinary programs cannot modify.

The app is written in Python, the engine and the service in Rust. The service uses ETW on Windows,
fanotify on Linux and Endpoint Security (through `eslogger`) on macOS.

## Limits

- The freeze comes **after** the first writes: blocking them would require a signed kernel driver.
- An attacker with administrator rights can stop the service and delete its copies.
- A script that starts one program per file escapes the freeze; the alert and the copies still work.
- Files over 200 MB and online-only cloud files are not copied.
- On macOS, the Full Disk Access step has not been tried on an ordinary user's Mac yet.

The full list is in the [French README](README.md#limites).

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md). Bypasses and false alarms are the most useful reports. Please
report vulnerabilities [privately](SECURITY.md).
