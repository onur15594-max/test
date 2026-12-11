"""Read-only compatibility check for fixed PE32 game module fingerprints.
No memory modification, injection, network requests, or third-party packages.
"""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import struct
import sys
from datetime import datetime, timezone

# Taken verbatim from the source's build_game_state_bindings.cpp,
# build_animation_bindings.cpp and build_material_bindings.cpp.
# Tuple: NT offset, timestamp, SizeOfImage, checksum, section count.
EXPECTED = {
    'client.dll': (0x150, 0x65272025, 0x5509000, 0xFA635F, 7),
    'engine.dll': (0x150, 0x64EE7E86, 0x39C0000, 0x64174E, 7),
    'materialsystem.dll': (0x118, 0x63DC3DE4, 0x114000, 0xDE784, 6),
    'tier0.dll': (0x110, 0x63DC10BA, 0x307000, 0x5E167, None),
    'localize.dll': (0x110, 0x63DC12AF, 0x3E000, 0x38859, 5),
}
# Default game path from the provided target process output.
DEFAULT_GAME = Path(r'C:\Program Files (x86)\Steam\steamapps\common\csgo legacy')


def get_u16(b: bytes, pos: int) -> int:
    return struct.unpack_from('<H', b, pos)[0]


def get_u32(b: bytes, pos: int) -> int:
    return struct.unpack_from('<I', b, pos)[0]


def inspect_pe(path: Path):
    with path.open('rb') as stream:
        h = stream.read(4096)
    if len(h) < 512 or h[:2] != b'MZ':
        raise ValueError('DOS MZ header missing')
    nt = get_u32(h, 0x3c)
    if nt + 0x100 > len(h) or h[nt:nt+4] != b'PE\0\0':
        raise ValueError('PE header missing')
    return (nt, get_u32(h, nt+8), get_u32(h, nt+0x50),
            get_u32(h, nt+0x58), get_u16(h, nt+6)), get_u16(h, nt+4), get_u16(h, nt+0x18)


def roots_for(name: str, root: Path):
    # Common Source/CSGO distributions put PE32 binaries in bin or csgo/bin.
    options = [root/'bin'/name, root/'csgo'/'bin'/name,
               root/name, root/'csgo'/name]
    options.extend(root.rglob(name))
    seen = set()
    for p in options:
        s = str(p).lower()
        if s not in seen and p.is_file():
            seen.add(s)
            yield p


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--game', type=Path, default=DEFAULT_GAME,
                        help='Game installation folder or csgo.exe path')
    args = parser.parse_args()
    root = args.game.parent if args.game.suffix.lower()=='.exe' else args.game
    report = []
    def say(line=''):
        print(line)
        report.append(line)
    say('SKEET HOOK - GAME BUILD COMPATIBILITY (READ ONLY)')
    say('Game folder: '+str(root))
    say('Expected fingerprints are from the uploaded C++ sources, not from a live game check.')
    say('')
    incompatible = False
    missing = False
    if not root.is_dir():
        say('ERROR: Game folder not found. Pass the folder after SURUM-KONTROL.cmd')
        incompatible = True
    else:
        for name, expected in EXPECTED.items():
            matches = list(roots_for(name, root))
            say('['+name+']')
            if not matches:
                say('  NOT FOUND - cannot establish compatibility')
                missing = True
                continue
            for path in matches:
                try:
                    actual, machine, magic = inspect_pe(path)
                except (OSError, ValueError, struct.error) as error:
                    say(f'  ERROR reading {path}: {error}')
                    incompatible = True
                    continue
                differences = []
                for desc, x, y in zip(('NT offset','Timestamp','SizeOfImage','Checksum','Sections'), expected, actual):
                    if x is not None and x != y:
                        differences.append(f'{desc}: expected 0x{x:X}, found 0x{y:X}')
                if machine != 0x14c or magic != 0x10b:
                    differences.append(f'PE type: expected PE32 x86, found machine=0x{machine:X} optional=0x{magic:X}')
                say('  File: '+str(path))
                say('  Result: '+('MISMATCH' if differences else 'HEADER MATCH'))
                say('  File timestamp (PE): '+datetime.fromtimestamp(actual[1], timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'))
                for difference in differences: say('    '+difference)
                if differences: incompatible = True
            say('')
    if incompatible:
        say('RESULT: INCOMPATIBLE OR UNVERIFIED. At least one module has a different PE identity.')
        say('Recompiling or switching injectors will not update hard-coded engine addresses.')
    elif missing:
        say('RESULT: INCOMPLETE. Some expected modules were not found in the game folder.')
    else:
        say('RESULT: PE HEADERS MATCH. This does not confirm instruction fingerprints, runtime hooks or safety.')
        say('If injection still fails, inspect the separate %TEMP%\\skeet_client_startup.log after rebuilding.')
    output = Path(__file__).resolve().parents[1] / 'CSGO-SURUM-SONUCU.txt'
    try:
        output.write_text('\n'.join(report)+'\n',encoding='utf-8')
        print('Saved:',output)
    except OSError as error:
        print('Could not write report:',error)
    return 2 if incompatible else 1 if missing else 0

if __name__ == '__main__':
    raise SystemExit(main())
