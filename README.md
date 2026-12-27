# SPECTER-FORENSICS

> **Read-Only Static Binary Triage, Mach-O/ELF/PE Header Decoder, Section Entropy Sparkline & Artifact Extractor** — Matrix phosphor terminal HUD.

```mermaid
flowchart LR
    Bin["Binary Sample (Read-Only)"] --> Magic["Format & Header Decoder (Mach-O/ELF/PE)"]
    Bin --> Ent["Sliding-Window Shannon Entropy Curve"]
    Bin --> Str["ASCII String & Indicator Extractor"]
    Magic & Ent & Str --> Out["Matrix Phosphor TUI / DFIR JSON"]
```

## Features

- **Format Fingerprinting**: Identifies Mach-O 64-bit, Universal Fat binaries, ELF, PE/COFF, ZIP, and PDF containers.
- **Packing & Obfuscation Entropy Curve**: Computes whole-file and 16-window Shannon entropy sparklines to spot packed or encrypted sections.
- **Static Indicator Extraction**: Surfaces embedded URLs, IPv4 literals, cryptographic primitives, and sensitive API symbols without executing the binary.

## Quick Start

```bash
# Run built-in synthetic triage demo
python3 specter.py

# Inspect any local binary (read-only)
python3 specter.py /bin/ls --json

# Run unit tests
python3 -m unittest -v
```

## Version History

| Version | Date | Highlights & Feature Additions |
| :--- | :--- | :--- |
| **`v2.2.0`** | `2026-01` | Added Universal/Fat Mach-O multi-arch header summary, improved printable IOC regex extraction, and polished Matrix TUI layout. |
| **`v1.8.0`** | `2024-10` | Implemented 16-window Shannon entropy sparklines to flag UPX-packed or encrypted binary sections without execution. |
| **`v1.3.0`** | `2023-06` | Added PE32/PE32+ COFF section table parsing alongside ELF64 and Mach-O 64-bit triage. |
| **`v1.0.0`** | `2022-04` | First stable release: strictly read-only multi-format binary header decoder, string/URL/IP artifact extractor, and unit tests. |
| **`v0.5.0`** | `2021-02` | Added Mach-O load-command walker and ELF section-header name resolver. |
| **`v0.1.0`** | `2020-05` | Initial read-only magic-byte identifier and SHA-256/MD5 forensic file hash utility. |

## License

MIT
