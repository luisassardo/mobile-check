# Security Policy

MobileCheck is built for high-risk users — journalists, sources, and human-rights
defenders — who use it to audit their own phones over USB. We take vulnerabilities
seriously and welcome responsible disclosure.

## Reporting a vulnerability

Email **security@c-lab.tools** with:

- a description of the issue and its impact,
- steps to reproduce (a proof-of-concept if possible),
- the affected version / commit and platform.

Please report **privately** — do not open a public issue, pull request, or social
post for security problems. If you need to encrypt your report, ask for our PGP key
at the same address.

We aim to acknowledge reports within **72 hours** and to share a remediation timeline
after triage. There is no paid bug-bounty program; we credit reporters in the release
notes unless you prefer to stay anonymous.

## Scope

In scope: this repository's code and the artifacts it produces (the desktop app and
installers, the scan engine, and the bundled/fetched toolchain such as adb and the MVT
workflow). Out of scope: third-party dependencies and the external tools themselves
(report those upstream), and social-engineering or physical attacks against maintainers.

Of particular interest: anything that breaks the read-only guarantee, exfiltrates device
data without consent, or compromises the integrity of the hash-pinned toolchain fetch.

## Known advisories in dependencies

We keep dependency alerts visible rather than silencing them, and explain the ones we
cannot act on.

**`glib` 0.18.5 — [GHSA-wrw7-89jp-8q8g](https://github.com/advisories/GHSA-wrw7-89jp-8q8g)
(moderate, unsoundness in `VariantStrIter`'s iterator impls).** Not present in any
artifact we ship. `glib` enters the graph only through GTK
(`tauri` > `muda`/`tao` > `gtk` > `atk` > `glib`), and Tauri uses GTK only on Linux —
macOS uses WebKit and Windows uses WebView2. MobileCheck publishes macOS and Windows
builds only. Verified two ways: `cargo tree` reports no dependency on `glib` for
`aarch64-apple-darwin`, `x86_64-apple-darwin`, or `x86_64-pc-windows-msvc`; and the
shipped macOS binary links no GTK/glib libraries and contains no `glib` symbols.

No fix is available at this level: `gtk` 0.18 requires `glib ^0.18`, so reaching the
patched 0.20 needs gtk-rs 0.20+, which is upstream in Tauri's dependency graph. This
resolves when Tauri bumps its GTK stack. Anyone building MobileCheck **for Linux** from
source should be aware the advisory applies to that build.

## Safe harbor

We will not pursue legal action against good-faith security research that respects user
privacy, avoids data destruction, and gives us reasonable time to fix the issue before
public disclosure.

## Languages

You can write to us in English, Spanish, or German.
