#!/usr/bin/env python3
"""Offline symbolicator for Mac.apk arm64 guest frames in `xctrace` traces.

The arm64-native runtime maps Android ELF files directly (not via dyld), so
xctrace records guest PCs as raw host VA frames.  This script joins those
addresses with a runtime address table and prints a symbolicated report.

Address table sources:
  * --map FILE: file written by the runtime with MACAPK_SYMBOL_MAP=FILE
    (preferred; already contains ASLR-biased runtime addresses).
  * --log FILE --lib-dir DIR: reconstruct the table from the runtime log's
    "[arm64-native] libX.so: mapped, base=0x... span=..." lines plus the
    original ELF files in DIR (useful for traces recorded before the map
    export existed).

Trace input:
  xcrun xctrace export --input TRACE \
    --xpath '/trace-toc/run[@number="1"]/data/table[@schema="time-profile"]'

The trace itself is not modified.  Output formats: top, tree, folded, json.
"""

import argparse
import bisect
import json
import os
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict

XPATH_PROFILE = '/trace-toc/run[@number="1"]/data/table[@schema="time-profile"]'
HEX_RE = re.compile(r'^0x[0-9a-fA-F]+$')


class SymbolMap:
    def __init__(self):
        self.modules = []  # (name, base, span)

    def add_module(self, name, base, span, rows):
        """rows: iterable of (start, size, offset, type, name)."""
        clean = []
        for start, size, offset, stype, sym in rows:
            if not sym:
                continue
            if size <= 0:
                continue
            clean.append((start, start + size, offset, stype, sym))
        clean.sort(key=lambda r: r[0])
        self.modules.append({
            'name': name,
            'base': base,
            'span': span,
            'rows': clean,
            'starts': [r[0] for r in clean],
        })

    def _lookup_module(self, addr):
        for mod in self.modules:
            if mod['base'] <= addr < mod['base'] + mod['span']:
                return mod
        return None

    def _lookup_row(self, mod, addr):
        rows = mod['rows']
        if not rows:
            return None
        i = bisect.bisect_right(mod['starts'], addr) - 1
        if i < 0:
            return None
        start, end, offset, stype, sym = rows[i]
        if start <= addr < end:
            return rows[i]
        return None

    def resolve(self, pc):
        """Return (label, module) for an absolute runtime PC, or None."""
        try:
            addr = int(pc, 0) if isinstance(pc, str) else int(pc)
        except (TypeError, ValueError):
            return None
        for probe in (addr, addr - 1):
            if probe < 0:
                continue
            mod = self._lookup_module(probe)
            if not mod:
                continue
            row = self._lookup_row(mod, probe)
            if row:
                start, end, offset, stype, sym = row
                return sym, mod['name']
            # Address is inside a guest mapping but no dynsym interval covers
            # it (local/static function or a gap).  Keep the module offset.
            return ('%s+%#x' % (mod['name'], probe - mod['base']), mod['name'])
        return None

    def load_map_file(self, path):
        with open(path, 'r', errors='replace') as f:
            current = None
            rows = []
            for line in f:
                line = line.rstrip('\r\n')
                if line.startswith('# macapk-symbol-map'):
                    if current is not None:
                        self.add_module(current[0], current[1], current[2], rows)
                        rows = []
                    m_mod = re.search(r'module=(\S+)', line)
                    m_base = re.search(r'base=(0x[0-9a-fA-F]+)', line)
                    m_span = re.search(r'span=(\d+)', line)
                    if m_mod and m_base and m_span:
                        current = (m_mod.group(1), int(m_base.group(1), 16),
                                   int(m_span.group(1)))
                    else:
                        current = None
                    continue
                if not line or line.startswith('#') or current is None:
                    continue
                parts = line.split('\t')
                if len(parts) < 5:
                    continue
                try:
                    start = int(parts[0], 16)
                    size = int(parts[1], 10)
                    offset = int(parts[2], 16)
                    stype = int(parts[3], 10)
                except ValueError:
                    continue
                rows.append((start, size, offset, stype, parts[4]))
            if current is not None:
                self.add_module(current[0], current[1], current[2], rows)

    def load_log_and_lib_dir(self, log_path, lib_dir):
        base_re = re.compile(
            r'\[arm64-native\]\s+(\S+):\s+mapped,\s+base=(0x[0-9a-fA-F]+)\s+span=(\d+)')
        seen = {}
        with open(log_path, 'r', errors='replace') as f:
            for line in f:
                m = base_re.search(line)
                if m:
                    seen[m.group(1)] = (int(m.group(2), 16), int(m.group(3)))
        if not seen:
            raise SystemExit('no "[arm64-native] ... mapped, base=... span=..." '
                             'lines found in %s' % log_path)
        for modname, (base, span) in seen.items():
            elf_path = os.path.join(lib_dir, modname)
            if not os.path.isfile(elf_path):
                print('[warn] missing guest ELF for %s: %s' % (modname, elf_path),
                      file=sys.stderr)
                continue
            rows = parse_elf_dynsym(elf_path, base)
            self.add_module(modname, base, span, rows)


def parse_elf_dynsym(path, base):
    """Return [(abs_start, st_size, st_value, st_type, name)] for funcs."""
    with open(path, 'rb') as f:
        d = f.read()
    if len(d) < 0x40 or d[:4] != b'\x7fELF' or d[4] != 2 or d[5] != 1:
        raise ValueError('not a little-endian ELF64 file: %s' % path)
    e_shoff = struct.unpack_from('<Q', d, 0x28)[0]
    e_shentsize = struct.unpack_from('<H', d, 0x3a)[0]
    e_shnum = struct.unpack_from('<H', d, 0x3c)[0]
    e_shstrndx = struct.unpack_from('<H', d, 0x3e)[0]
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        if o + 64 > len(d):
            break
        (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
         sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(
            '<IIQQQQIIQQ', d, o)
        secs.append({
            'name_off': sh_name, 'type': sh_type, 'addr': sh_addr,
            'offset': sh_offset, 'size': sh_size, 'link': sh_link,
            'entsize': sh_entsize,
        })
    if not secs:
        return []
    shstr = b''
    if 0 <= e_shstrndx < len(secs):
        s = secs[e_shstrndx]
        shstr = d[s['offset']:s['offset'] + s['size']]
    for s in secs:
        end = shstr.find(b'\0', s['name_off'])
        s['name'] = shstr[s['name_off']:end].decode(errors='replace')
    dynsym = next((s for s in secs if s['type'] == 11), None)
    if dynsym is None:
        dynsym = next((s for s in secs if s['name'] == '.dynsym'), None)
    if dynsym is None:
        return []
    dynstr = secs[dynsym['link']]
    strtab = d[dynstr['offset']:dynstr['offset'] + dynstr['size']]
    entsize = dynsym['entsize'] or 24
    rows = []
    for i in range(dynsym['size'] // entsize):
        o = dynsym['offset'] + i * entsize
        if o + 24 > len(d):
            break
        st_name, st_info, st_other, st_shndx, st_value, st_size = \
            struct.unpack_from('<IBBHQQ', d, o)
        if st_shndx == 0 or st_name == 0 or st_name >= len(strtab):
            continue
        end = strtab.find(b'\0', st_name)
        name = strtab[st_name:end].decode(errors='replace') if end >= 0 else ''
        if not name:
            continue
        stype = st_info & 0xf
        if stype not in (2, 10):  # STT_FUNC, STT_GNU_IFUNC
            continue
        rows.append((base + st_value, st_size, st_value, stype, name))
    return rows


def export_profile_xml(trace, xml_path=None):
    if xml_path:
        return ET.parse(xml_path).getroot()
    if not os.path.isdir(trace):
        # Permit passing an already-exported XML file directly as --trace.
        return ET.parse(trace).getroot()
    proc = subprocess.run(
        ['xcrun', 'xctrace', 'export', '--input', trace, '--xpath', XPATH_PROFILE],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise SystemExit('xctrace export failed: %s' % proc.stderr.strip())
    return ET.fromstring(proc.stdout)


def resolve_element(el, id_map):
    seen = set()
    while el is not None and el.get('ref'):
        ref = el.get('ref')
        if ref in seen:
            return None
        seen.add(ref)
        el = id_map.get(ref)
    return el


def element_text(el, id_map):
    el = resolve_element(el, id_map)
    if el is None:
        return None
    return el.text


def frame_records(root):
    """Yield (frames_leaf_to_root, weight_ns) from a time-profile XML tree."""
    id_map = {}
    for el in root.iter():
        ident = el.get('id')
        if ident:
            id_map[ident] = el
    for row in root.iter('row'):
        weight_el = row.find('weight')
        weight = 0
        if weight_el is not None:
            txt = element_text(weight_el, id_map)
            if txt:
                try:
                    weight = int(txt.strip())
                except ValueError:
                    weight = 0
        bt = row.find('.//tagged-backtrace')
        if bt is None:
            continue
        frames = []
        for fr in bt.findall('frame'):
            defn = resolve_element(fr, id_map)
            if defn is None:
                continue
            addr = defn.get('addr') or fr.get('addr')
            name = defn.get('name') or fr.get('name')
            binary = defn.find('binary')
            bname = None
            if binary is not None:
                bdef = resolve_element(binary, id_map)
                if bdef is not None:
                    bname = bdef.get('name')
            frames.append({'addr': addr, 'name': name, 'binary': bname})
        if frames:
            yield frames, weight


def demangle_all(names):
    names = sorted({n for n in names if n and n.startswith('_Z')})
    if not names:
        return {}
    for cmd in (['xcrun', 'llvm-cxxfilt'], ['c++filt']):
        try:
            p = subprocess.run(cmd, input='\n'.join(names) + '\n',
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               text=True)
            if p.returncode == 0:
                out = p.stdout.splitlines()
                if len(out) == len(names):
                    return dict(zip(names, out))
        except (OSError, subprocess.SubprocessError):
            pass
    return {}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--trace', required=True,
                    help='xctrace .trace bundle, or already-exported time-profile XML')
    ap.add_argument('--map', help='runtime MACAPK_SYMBOL_MAP TSV')
    ap.add_argument('--log', help='runtime log (fallback with --lib-dir)')
    ap.add_argument('--lib-dir', help='extracted arm64 lib directory (fallback)')
    ap.add_argument('--format', choices=('top', 'tree', 'folded', 'json'),
                    default='top')
    ap.add_argument('--output', '-o', help='write report here instead of stdout')
    ap.add_argument('--top', type=int, default=40, help='rows in top table')
    ap.add_argument('--max-depth', type=int, default=12, help='tree max depth')
    ap.add_argument('--no-demangle', action='store_true')
    args = ap.parse_args()

    if not args.map and not (args.log and args.lib_dir):
        ap.error('provide --map, or both --log and --lib-dir')

    symmap = SymbolMap()
    if args.map:
        symmap.load_map_file(args.map)
    if args.log and args.lib_dir:
        symmap.load_log_and_lib_dir(args.log, args.lib_dir)
    if not symmap.modules:
        ap.error('symbol map is empty')

    root = export_profile_xml(args.trace)

    raw_stacks = []
    unknown_addrs = set()
    for frames, weight in frame_records(root):
        labels = []
        for fr in frames:
            resolved = symmap.resolve(fr['addr'])
            if resolved:
                label, _mod = resolved
            else:
                name = fr['name']
                if name and not HEX_RE.match(name):
                    label = name
                elif fr['addr']:
                    label = fr['addr']
                    unknown_addrs.add(fr['addr'])
                else:
                    continue
            labels.append(label)
        if labels:
            raw_stacks.append((labels, weight))

    dmap = {} if args.no_demangle else demangle_all(
        {lbl for labels, _w in raw_stacks for lbl in labels})
    if dmap:
        print('[info] demangled %d C++ symbols' % len(dmap), file=sys.stderr)

    samples = len(raw_stacks)
    total_ns = sum(w for _labels, w in raw_stacks)
    self_ns = defaultdict(int)
    incl_ns = defaultdict(int)
    folded = defaultdict(int)
    # Tree node: {'weight': ns, 'children': {label: node}}
    tree = {'weight': 0, 'children': {}}

    def disp(label):
        return dmap.get(label, label)

    for labels_leaf_first, weight in raw_stacks:
        labels = [disp(x) for x in labels_leaf_first]
        root_to_leaf = list(reversed(labels))
        folded[';'.join(root_to_leaf)] += weight
        self_ns[labels[0]] += weight
        for fn in set(labels):
            incl_ns[fn] += weight
        node = tree
        node['weight'] += weight
        for fn in root_to_leaf:
            child = node['children'].setdefault(fn, {'weight': 0, 'children': {}})
            child['weight'] += weight
            node = child

    def fmt_ms(ns):
        return '%.3f' % (ns / 1e6)

    out = sys.stdout
    fh = None
    if args.output:
        fh = open(args.output, 'w')
        out = fh
    try:
        if args.format == 'folded':
            for stack, w in sorted(folded.items(), key=lambda kv: -kv[1]):
                out.write('%s\t%d\n' % (stack, w))
        elif args.format == 'json':
            obj = {
                'samples': samples,
                'total_ns': total_ns,
                'functions': [
                    {'function': fn, 'self_ns': self_ns.get(fn, 0),
                     'inclusive_ns': incl_ns.get(fn, 0)}
                    for fn in sorted(incl_ns, key=lambda f: (-incl_ns[f], f))
                ],
                'stacks': [
                    {'stack': stack.split(';'), 'weight_ns': w}
                    for stack, w in sorted(folded.items(), key=lambda kv: -kv[1])
                ],
                'unknown_addresses': sorted(unknown_addrs),
            }
            json.dump(obj, out, indent=2)
            out.write('\n')
        elif args.format == 'tree':
            out.write('samples=%d total_ms=%s\n' % (samples, fmt_ms(total_ns)))
            def dump(node, depth):
                for fn, child in sorted(node['children'].items(),
                                        key=lambda kv: -kv[1]['weight']):
                    if depth > args.max_depth:
                        out.write('%s...\n' % ('  ' * depth))
                        return
                    out.write('%s%s  [%s ms]\n' %
                              ('  ' * depth, fn, fmt_ms(child['weight'])))
                    dump(child, depth + 1)
            dump(tree, 0)
        else:  # top
            out.write('samples=%d total=%s ms\n' % (samples, fmt_ms(total_ns)))
            out.write('\nTop functions by inclusive time:\n')
            out.write('%-12s %-12s %s\n' % ('Inclusive(ms)', 'Self(ms)', 'Function'))
            for fn in sorted(incl_ns, key=lambda f: (-incl_ns[f], f))[:args.top]:
                out.write('%-12s %-12s %s\n' %
                          (fmt_ms(incl_ns[fn]), fmt_ms(self_ns.get(fn, 0)), fn))
            if unknown_addrs:
                out.write('\nUnresolved addresses: %d\n' % len(unknown_addrs))
                for a in sorted(unknown_addrs, key=lambda x: int(x, 16))[:20]:
                    out.write('  %s\n' % a)
    finally:
        if fh:
            fh.close()


if __name__ == '__main__':
    main()
