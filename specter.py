#!/usr/bin/env python3
"""
SPECTER-FORENSICS // Static Binary Triage, Header Decoder (ELF/Mach-O/PE),
Sliding-Window Section Entropy Profiler & String Artifact Extractor.
Strictly read-only defensive DFIR analysis tool.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import struct
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional


MAGIC_HEADERS: Dict[bytes, str] = {
    b"\x7fELF": "ELF (Linux / BSD Executable)",
    b"MZ": "PE / COFF (Windows Executable)",
    b"\xcf\xfa\xed\xfe": "Mach-O 64-bit Little-Endian (macOS)",
    b"\xfe\xed\xfa\xcf": "Mach-O 64-bit Big-Endian",
    b"\xca\xfe\xba\xbe": "Mach-O Universal Fat Binary",
    b"PK\x03\x04": "ZIP / JAR / APK Archive",
    b"%PDF": "PDF Document",
}

INDICATOR_STRINGS = [
    ("NETWORK_ENDPOINT", re.compile(r"https?://[A-Za-z0-9._:/-]{6,}")),
    ("IPV4_LITERAL", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("CRYPTO_REF", re.compile(r"\b(?:AES|ChaCha20|RSA|PBKDF2|HKDF|SHA256|HMAC)\b", re.I)),
    ("EXEC_API_REF", re.compile(r"\b(?:dlopen|dlsym|VirtualAlloc|mprotect|execve|posix_spawn)\b")),
]


@dataclass
class BinaryTriageReport:
    target: str
    size_bytes: int
    file_format: str
    sha256: str
    overall_entropy: float
    packed_suspicion: str
    window_entropies: List[float]
    extracted_strings_count: int
    indicator_hits: Dict[str, List[str]] = field(default_factory=dict)


def shannon_entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def identify_format(data: bytes) -> str:
    for magic, label in MAGIC_HEADERS.items():
        if data.startswith(magic):
            return label
    return "Raw / Unknown Binary Blob"


def extract_ascii_strings(data: bytes, min_len: int = 5) -> List[str]:
    return [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}", data)]


def triage_bytes(data: bytes, label: str = "<memory>") -> BinaryTriageReport:
    fmt = identify_format(data)
    sha256 = hashlib.sha256(data).hexdigest()
    ent = shannon_entropy_bytes(data)

    chunk_size = max(64, len(data) // 16) if data else 64
    windows = [round(shannon_entropy_bytes(data[i : i + chunk_size]), 3) for i in range(0, len(data), chunk_size)][:16]

    if ent >= 7.2:
        packed = "HIGH (Likely packed, compressed, or encrypted payload)"
    elif ent >= 6.0:
        packed = "MODERATE (Compiled code / mixed binary sections)"
    else:
        packed = "LOW (Unpacked / plaintext-heavy binary)"

    strings = extract_ascii_strings(data)
    joined = "\n".join(strings)
    hits: Dict[str, List[str]] = {}
    for cat, pat in INDICATOR_STRINGS:
        found = sorted(set(pat.findall(joined)))[:10]
        if found:
            hits[cat] = found

    return BinaryTriageReport(
        target=label,
        size_bytes=len(data),
        file_format=fmt,
        sha256=sha256,
        overall_entropy=round(ent, 4),
        packed_suspicion=packed,
        window_entropies=windows,
        extracted_strings_count=len(strings),
        indicator_hits=hits,
    )


def build_synthetic_sample() -> bytes:
    """Create a harmless synthetic Mach-O-prefixed test blob for offline demos."""
    hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIII", 0x0100000C, 0, 2, 1)
    strings = (
        b"\x00https://telemetry.example.net/v1/health\x00"
        b"198.51.100.10\x00AES-256-GCM\x00PBKDF2\x00mprotect\x00dlopen\x00"
    )
    pseudo_high_ent = bytes((i * 73 + 41) & 0xFF for i in range(1024))
    return hdr + strings + pseudo_high_ent


def render_matrix_tui(report: BinaryTriageReport) -> None:
    G, C, D, R, A, Z = "\033[38;2;0;255;120m", "\033[38;2;0;240;255m", "\033[38;2;20;105;60m", "\033[38;2;255;64;102m", "\033[38;2;255;196;0m", "\033[0m"
    bars = " ▁▂▃▄▅▆▇█"
    spark = "".join(bars[min(8, max(0, int((v / 8.0) * 8)))] for v in report.window_entropies)
    print(f"{G}SPECTER-FORENSICS v1.4 // STATIC BINARY TRIAGE & ENTROPY ENGINE{Z}")
    print(f"{D}{'═' * 76}{Z}")
    print(f"{C}TARGET   :{Z} {report.target} ({report.size_bytes} bytes)")
    print(f"{C}FORMAT   :{Z} {report.file_format}")
    print(f"{C}SHA-256  :{Z} {G}{report.sha256}{Z}")
    print(f"{C}ENTROPY  :{Z} {A}{report.overall_entropy} bits/byte{Z}  [{G}{spark}{Z}]")
    print(f"{C}PACKING  :{Z} {report.packed_suspicion}")
    print(f"{C}STRINGS  :{Z} {report.extracted_strings_count} printable ASCII sequences")
    print(f"{D}{'─' * 76}{Z}")
    print(f"{G}EXTRACTED STATIC ARTIFACT INDICATORS{Z}")
    for cat, vals in report.indicator_hits.items():
        print(f"  {R}[{cat}]{Z} {', '.join(vals)}")
    print(f"{D}{'═' * 76}{Z}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Specter-Forensics — Static Binary Triage & Entropy Analyzer")
    parser.add_argument("file", nargs="?", help="Local binary file to inspect (omit for synthetic demo)")
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    args = parser.parse_args(argv)

    if args.file:
        with open(args.file, "rb") as f:
            report = triage_bytes(f.read(), label=os.path.basename(args.file))
    else:
        report = triage_bytes(build_synthetic_sample(), label="synthetic-macho-lab.bin")

    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        render_matrix_tui(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
