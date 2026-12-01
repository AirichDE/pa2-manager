#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pa2preset.py  -  Parser/Viewer fuer dbx DriveRack PA2 .preset Dateien
Nutzung:
    python pa2preset.py <datei.preset>            -> lesbare Ansicht
    python pa2preset.py <datei.preset> --json      -> JSON
    python pa2preset.py <datei.preset> --floats     -> nur die Float-Werte mit Offsets

Format (reverse-engineered):
  - 9x uint32 big-endian Header. Header[8] = Laenge des Textteils in Bytes.
  - Textteil: kommagetrennte Tokens -> Topologie (CLASS-Bloecke, Namen, NumChans, NumBands ...)
  - Binaerteil danach: Stream aus (optionalem Index) + float32 big-endian = die eigentlichen Werte.
"""
import sys, struct, json, re

def read_file(path):
    with open(path, 'rb') as f:
        return f.read()

def parse_header(d):
    hdr = list(struct.unpack('>9I', d[:36]))
    return hdr

def split_sections(d, hdr):
    text_len = hdr[8]
    text_start = 36
    text_end = text_start + text_len
    # Sicherung: falls Header-Laenge nicht passt, Textende am ersten langen Nicht-Text-Lauf suchen
    if not (0 < text_len < len(d)):
        m = re.search(rb'PRESET,', d)
        ts = m.start() if m else 36
        # erstes Vorkommen von >=4 aufeinanderfolgenden nicht-druckbaren Bytes nach ts
        run = 0
        text_end = len(d)
        for i in range(ts, len(d)):
            b = d[i]
            if 32 <= b < 127 or b in (9,10,13):
                run = 0
            else:
                run += 1
                if run >= 6:
                    text_end = i - run + 1
                    break
        text_start = ts
    text = d[text_start:text_end].decode('latin1', 'replace')
    binsec = d[text_end:]
    return text, binsec, text_start, text_end

def parse_topology(text):
    toks = [t for t in text.split(',')]
    blocks = []
    cur = None
    i = 0
    # Struktur: ...CLASS,<ClassName>,<InstanceName>,<key>,<val>,<key>,<val>,...,CLASS,...
    while i < len(toks):
        t = toks[i]
        if t == 'CLASS':
            if cur: blocks.append(cur)
            cls = toks[i+1] if i+1 < len(toks) else ''
            name = toks[i+2] if i+2 < len(toks) else ''
            cur = {'class': cls, 'name': name, 'params': {}}
            i += 3
            continue
        if cur is not None and i+1 < len(toks):
            key = toks[i]; val = toks[i+1]
            # nur plausible key/val-Paare (key nicht leer, kein weiterer Strukturmarker)
            if key and key not in ('AUDIOPATH','EMPTY','PRESET'):
                cur['params'][key] = val
                i += 2
                continue
        i += 1
    if cur: blocks.append(cur)
    return blocks, toks

def extract_floats(binsec, base_offset):
    """Scannt den Binaerteil nach plausiblen float32 big-endian Werten."""
    vals = []
    for off in range(0, len(binsec) - 3):
        raw = binsec[off:off+4]
        try:
            f = struct.unpack('>f', raw)[0]
        except struct.error:
            continue
        af = abs(f)
        # plausibel: 0, oder Betrag zwischen 1e-3 und 1e6, keine NaN/Inf
        if f == 0.0:
            continue
        if f != f or af == float('inf'):
            continue
        if 1e-3 <= af <= 1e6:
            vals.append((base_offset + off, round(f, 4)))
    return vals

def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    path = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else ''
    d = read_file(path)
    hdr = parse_header(d)
    text, binsec, ts, te = split_sections(d, hdr)
    blocks, toks = parse_topology(text)

    if mode == '--json':
        floats = extract_floats(binsec, te)
        out = {'file': path, 'size': len(d), 'header': hdr,
               'text_range': [ts, te], 'blocks': blocks,
               'num_floats': len(floats),
               'floats': [{'offset': o, 'value': v} for o, v in floats]}
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return

    if mode == '--floats':
        floats = extract_floats(binsec, te)
        print(f"# {len(floats)} float32-Werte (big-endian) im Binaerteil ab Offset {te}")
        for o, v in floats:
            print(f"  0x{o:04X} ({o:5d}) : {v}")
        return

    # Standard: lesbare Ansicht
    print("="*70)
    print(f"dbx PA2 Preset:  {path}")
    print(f"Groesse: {len(d)} Bytes | Header: {hdr}")
    print(f"Textteil: Bytes {ts}..{te} ({te-ts} B) | Binaerteil: {len(binsec)} B")
    print("="*70)
    print(f"\nSIGNALKETTE / BLOECKE ({len(blocks)}):\n")
    for b in blocks:
        if not b['class']:
            continue
        p = b['params']
        extra = "  ".join(f"{k}={v}" for k, v in p.items()) if p else ""
        print(f"  [{b['class']}]  \"{b['name']}\"")
        if extra:
            print(f"        {extra}")
    floats = extract_floats(binsec, te)
    print(f"\nWERTE: {len(floats)} float32-Zahlen im Binaerteil "
          f"(EQ-Gains/Frequenzen/Q/Delays).")
    print("  -> vollstaendige Liste mit:  python pa2preset.py <datei> --floats")
    # kleine Vorschau
    prev = floats[:16]
    if prev:
        print("  Vorschau:", ", ".join(str(v) for _, v in prev), "...")

if __name__ == '__main__':
    main()
