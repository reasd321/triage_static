#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import base64
import datetime as dt
import hashlib
import glob
import io
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple, Any

try:
    import pefile
except ImportError:
    pefile = None

PRINTABLE_RE = re.compile(rb"[ -~]{4,}")
UTF16LE_RE = re.compile(rb"(?:[ -~]\x00){4,}")
URL_RE = re.compile(rb"https?://[^\s'\"<>]+", re.IGNORECASE)
IP_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b")
B64_RE = re.compile(rb"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])")
MUTEX_HINT_RE = re.compile(rb"(?:Global\\|Local\\)[^\\\s]{3,}")
SUSPECT_SECTION_NAMES = {b'upx0', b'upx1', b'.aspack', b'.adata', b'.adata1', b'.ndata', b'.petite', b'.boom', b'.mpress', b'.themida'}
SUSPECT_APIS = {b'VirtualAlloc', b'VirtualProtect', b'WriteProcessMemory'
                , b'CreateRemoteThread', b'LoadLibraryA', b'GetProcAddress', b'WinExec', b'ShellExecuteA', b'URLDownloadToFileA'}
SUSPECT_DLLS = {b'ws2_32.dll', b'wininet.dll', b'urlmon.dll', b'advapi32.dll', b'crypt32.dll'}

def compute_hashes(data: bytes) -> Dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest()
    }

def read_file_bytes(path: Path) -> bytes:
    with path.open("rb") as f:
        return f.read()

def is_pe(data: bytes) -> bool:
    return data[:2] == b'MZ'

def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    counts = [0]*256
    for x in b:
        counts[x] += 1
    ent = 0.0
    n = len(b)
    for c in counts:
        if c:
            p = c/n
            ent -= p * math.log2(p)
    return ent

def extract_strings(data: bytes, limit: int = 2000) -> Dict[str, List[str]]:
    ascii_matches = [m.group().decode('ascii', errors='ignore') for m in PRINTABLE_RE.finditer(data)]
    utf16_matches = [m.group().decode('utf-16le', errors='ignore') for m in UTF16LE_RE.finditer(data)]
    def uniq(seq):
        seen = set()
        out = []
        for s in seq:
            if s not in seen:
                seen.add(s)
                out.append(s)
        return out
    ascii_matches = uniq(ascii_matches)[:limit]
    utf16_matches = uniq(utf16_matches)[:limit]
    return {"ascii": ascii_matches, "utf16le": utf16_matches}

def detect_base64_candidates(strings_all: List[str]) -> List[str]:
    out = []
    for s in strings_all:
        if len(s) < 20:
            continue
        if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s) and len(s) % 4 == 0:
            out.append(s)
    return out[:200]

def safe_b64_decode(s: str) -> str:
    try:
        pad = (-len(s)) % 4
        s_padded = s + "="*pad
        return base64.b64decode(s_padded.encode(), validate=False).decode('utf-8', errors='ignore')
    except Exception:
        return ""

def analyze_pe(data: bytes) -> Dict[str, Any]:
    if pefile is None:
        return {"error": "pefile not installed", "is_pe": is_pe(data)}
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']
        ])
    except Exception as e:
        return {"error": f"pefile parse failed: {e}", "is_pe": is_pe(data)}

    imports = []
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll or b""
            for imp in entry.imports:
                name = imp.name or b""
                imports.append((dll.lower(), name))

    sections = []
    total_size = len(data)
    overlay_offset = pe.sections[-1].PointerToRawData + pe.sections[-1].SizeOfRawData if pe.sections else 0
    overlay_size = max(0, total_size - overlay_offset)

    for s in pe.sections:
        try:
            raw = s.get_data()
        except Exception:
            raw = b""
        sections.append({
            "name": (s.Name or b"").rstrip(b"\x00").decode(errors='ignore'),
            "vsize": int(s.Misc_VirtualSize),
            "rsize": int(s.SizeOfRawData),
            "entropy": round(entropy(raw), 3)
        })

    header_ts = getattr(pe, 'FILE_HEADER', None)
    comp_time = None
    if header_ts and hasattr(header_ts, 'TimeDateStamp'):
        try:
            comp_time = dt.datetime.utcfromtimestamp(header_ts.TimeDateStamp).isoformat() + "Z"
        except Exception:
            comp_time = None

    return {
        "is_pe": True,
        "imports": [(dll.decode(errors='ignore'), fn.decode(errors='ignore')) for dll, fn in imports],
        "sections": sections,
        "overlay_size": overlay_size,
        "compile_time_utc": comp_time,
        "entrypoint_rva": hex(getattr(pe, 'OPTIONAL_HEADER', object()).AddressOfEntryPoint) if hasattr(pe, 'OPTIONAL_HEADER') else None,
        "subsystem": getattr(getattr(pe, 'OPTIONAL_HEADER', object()), 'Subsystem', None)
    }

def heuristics(findings: Dict[str, Any], strings_map: Dict[str, List[str]]) -> Dict[str, Any]:
    score = 0
    reasons = []

    ascii_bytes = "\n".join(strings_map["ascii"]).encode()
    utf_bytes = "\n".join(strings_map["utf16le"]).encode()

    urls = set([m.group().decode(errors='ignore') for m in URL_RE.finditer(ascii_bytes + b"\n" + utf_bytes)])
    ips = set([m.group().decode(errors='ignore') for m in IP_RE.finditer(ascii_bytes + b"\n" + utf_bytes)])

    if urls:
        score += 2
        reasons.append(f"URLs found: {min(len(urls),10)} (ex: {next(iter(urls))[:60]})")
    if ips:
        score += 1
        reasons.append(f"IP literals found: {min(len(ips),10)}")

    all_strings = strings_map["ascii"] + strings_map["utf16le"]
    b64c = detect_base64_candidates(all_strings)
    if len(b64c) >= 10:
        score += 2
        reasons.append(f"Many base64-like strings: {len(b64c)}")
    elif len(b64c) >= 3:
        score += 1
        reasons.append(f"Some base64-like strings: {len(b64c)}")

    mutex_hits = set([m.group().decode(errors='ignore') for m in MUTEX_HINT_RE.finditer((ascii_bytes + b"\n" + utf_bytes))])
    if mutex_hits:
        score += 1
        reasons.append("Mutex-like strings present")

    if findings.get("is_pe"):
        if "error" in findings:
            reasons.append(f"PE parse warning: {findings['error']}")
        else:
            secs = findings.get("sections", [])
            if secs:
                ent_high = any(s.get("entropy", 0) > 7.2 for s in secs)
                if ent_high:
                    score += 2
                    reasons.append("Section with very high entropy (>7.2)")
                names = {s.get("name","").lower().encode() for s in secs}
                if names & SUSPECT_SECTION_NAMES:
                    score += 2
                    reasons.append("Suspicious section name (e.g., UPX, ASPACK)")
                avg_ent = sum(s.get("entropy",0) for s in secs)/len(secs)
                if avg_ent > 6.8:
                    score += 1
                    reasons.append("High average entropy in sections (>6.8)")

            imps = findings.get("imports", [])
            if imps:
                dlls = {dll.lower().encode() for dll, fn in imps}
                fns = {fn.encode() for dll, fn in imps}
                if dlls & SUSPECT_DLLS:
                    score += 1
                    reasons.append("Suspicious network/crypto DLLs imported")
                if fns & SUSPECT_APIS:
                    score += 3
                    reasons.append("Suspicious process injection / downloading APIs")

            overlay = findings.get("overlay_size", 0)
            if overlay and overlay > 0:
                # +1 if overlay > 0.5% din fisier (aprox, fara size total)
                score += 1
                reasons.append(f"Overlay present (~{overlay} bytes)")

    score = max(0, min(10, score))
    verdict = "malicious-leaning" if score >= 7 else "suspicious" if score >= 4 else "benign-leaning"
    return {"score": score, "verdict": verdict, "reasons": reasons, "urls": sorted(urls)[:10], "ips": sorted(ips)[:10], "b64_candidates": b64c[:10]}

def render_markdown(path: Path, hashes: Dict[str,str], strings_map: Dict[str,List[str]], findings: Dict[str,Any], h: Dict[str,Any]) -> str:
    now = dt.datetime.utcnow().isoformat() + "Z"
    name = path.name
    size = path.stat().st_size
    pe_ok = findings.get("is_pe", False)

    sect_summary = ""
    if pe_ok and "sections" in findings and not findings.get("error"):
        sect_summary += "| Name | Raw Size | Virt Size | Entropy |\n|---|---:|---:|---:|\n"
        for s in findings["sections"]:
            sect_summary += f"| {s.get('name','')} | {s.get('rsize',0)} | {s.get('vsize',0)} | {s.get('entropy',0):.3f} |\n"
    elif pe_ok and findings.get("error"):
        sect_summary = f"_PE parse warning: {findings['error']}_\n"
    else:
        sect_summary = "_Not a valid PE or PE header missing. Strings-only analysis performed._\n"

    imports_summary = ""
    if pe_ok and "imports" in findings and not findings.get("error"):
        sample_imps = findings["imports"][:40]
        if sample_imps:
            imports_summary = "```\n" + "\n".join([f"{dll} : {fn}" for dll, fn in sample_imps]) + "\n```\n"
        else:
            imports_summary = "_No imports found or import table not parsed._\n"

    urls_block = "\n".join(h["urls"]) if h["urls"] else "—"
    ips_block = "\n".join(h["ips"]) if h["ips"] else "—"
    b64_preview = ""
    for s in h["b64_candidates"]:
        dec = safe_b64_decode(s)
        if dec:
            dec_line = dec.replace("\n"," ")[:120]
        else:
            dec_line = ""
        b64_preview += f"- `{s[:60]}...`  =>  \"{dec_line}\"\n"
        
    reasons_block = "".join([f"- {r}\n" for r in h['reasons']]) if h['reasons'] else "- (n/a)\n"

    md = f"""# Triage raport (static, 1 pagina)

**Fisier:** {name}  
**Dimensiune:** {size} bytes  
**Data analiza (UTC):** {now}

## 1. Hashes
- MD5: `{hashes['md5']}`  
- SHA1: `{hashes['sha1']}`  
- SHA256: `{hashes['sha256']}`

## 2. Verdict preliminar
- **Scor:** {h['score']}/10  
- **Verdict:** **{h['verdict']}** - **Motive cheie:** {reasons_block}

## 3. Rezumat PE
- **Este PE:** {pe_ok}
- **Compile time (UTC):** {findings.get('compile_time_utc','—')}
- **Entrypoint RVA:** {findings.get('entrypoint_rva','—')}
- **Subsystem:** {findings.get('subsystem','—')}
- **Overlay size:** {findings.get('overlay_size','—')} bytes

### 3.1 Sectiuni
{sect_summary}

### 3.2 Importuri (mostra)
{imports_summary}

## 4. Strings si indicatori
- **URLs:** {urls_block}

- **IP literals:** {ips_block}

- **Base64 candidates (preview decode):** {b64_preview if b64_preview else "—"}

## 5. Recomandari
- Daca scor >= 7: analiza dinamica in sandbox/VM izolata; verificare reputatie pe hash; blocare temporara in EDR.  
- Daca scor 4–6: colectare context (provenienta, semnatura AV, reputatie), analiza focus pe importuri si sectiuni.  
- Daca scor <= 3: probabil benign; totusi verifica sursa si semnatura digitala (daca exista).

---
_Generat de triage_static.py (fara executie)._
"""
    return md

def analyze_path(path: Path, out_dir: Path) -> Dict[str, Any]:
    data = read_file_bytes(path)
    hashes = compute_hashes(data)
    strings_map = extract_strings(data)
    findings = {"is_pe": is_pe(data)}
    if findings["is_pe"]:
        findings.update(analyze_pe(data))
    h = heuristics(findings, strings_map)
    md = render_markdown(path, hashes, strings_map, findings, h)
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / f"{path.name}.md"
    with report_path.open("w", encoding="utf-8") as f:
        f.write(md)
    return {"file": str(path), "report": str(report_path), "score": h["score"], "verdict": h["verdict"], "sha256": hashes["sha256"]}

def main():
    p = argparse.ArgumentParser(description="Triage static ultra-rapid (fara executie)")
    p.add_argument("targets", nargs="+", help="Fisiere sau pattern-uri (ex: *.exe)")
    p.add_argument("--out", default="./reports", help="Folder pentru rapoarte (md)")
    args = p.parse_args()


    paths: List[Path] = []
    for t in args.targets:
        # Folosim glob.glob() pentru a extinde șabloanele, ceea ce rezolvă eroarea Non-relative patterns
        matches = [Path(p) for p in glob.glob(t)]
        
        # Verificăm dacă fișierul există literal, în cazul în care nu a fost extins ca pattern.
        if not matches and os.path.isfile(t):
            matches = [Path(t)]
            
        paths.extend(matches)

    out_dir = Path(args.out)
    summary = []
    for path in paths:
        if path.is_file():
            try:
                result = analyze_path(path, out_dir)
                print(f"[OK] {path} -> {result['report']} (score={result['score']}, verdict={result['verdict']})")
                summary.append(result)
            except Exception as e:
                print(f"[ERR] {path}: {e}", file=sys.stderr)


    if summary:
        with (out_dir / "summary.json").open("w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

if __name__ == "__main__":
    main()