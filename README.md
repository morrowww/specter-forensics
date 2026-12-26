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

## License

MIT
