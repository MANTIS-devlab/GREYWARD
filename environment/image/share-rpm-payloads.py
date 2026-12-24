#!/usr/bin/env python3
"""Share identical RPMs in a disposable, offline ISO staging tree."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import os
import stat
import tempfile


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').digest()


def share(root, apply=False):
    root = root.resolve(strict=True)
    if not (root / 'offline/manifest.json').is_file():
        raise ValueError('Expected the staged production directory')
    files = []
    for group in ('offline/rpm/Packages', 'rpms', 'mailcraft-repository'):
        location = root / group
        if not location.is_dir() or location.resolve() != location:
            raise ValueError(f'Invalid RPM directory {group}')
        files.extend(sorted(location.rglob('*.rpm')))
    sizes = Counter()
    for path in files:
        if path.resolve() != path or not path.is_file():
            raise ValueError('Only regular, staged files may be shared')
        sizes[path.stat().st_size] += 1
    seen = {}
    matches = []
    for path in files:
        info = path.stat()
        if sizes[info.st_size] < 2:
            continue
        key = (info.st_size, digest(path))
        first = seen.setdefault(key, path)
        if first.samefile(path):
            continue
        source = first.stat()
        if any(getattr(source, field) != getattr(info, field)
               for field in ('st_uid', 'st_gid', 'st_mode', 'st_dev')):
            raise ValueError('Incompatible RPM ownership, mode or filesystem')
        if stat.S_IMODE(source.st_mode) != 0o644:
            raise ValueError('Expected read-only public RPM inputs with mode 0644')
        matches.append((first, path, key))
    if apply:
        for first, path, (size, expected) in matches:
            with tempfile.TemporaryDirectory(dir=path.parent) as temp:
                link = Path(temp) / path.name
                os.link(first, link, follow_symlinks=False)
                if digest(link) != expected or digest(path) != expected:
                    raise ValueError('Staged content changed')
                os.replace(link, path)
            if not first.samefile(path) or path.stat().st_size != size:
                raise ValueError('Shared RPM verification failed')
    return len(files), len(matches), sum(key[0] for _, _, key in matches)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', type=Path)
    parser.add_argument('--apply', action='store_true', help='Replace duplicate staged RPMs with hard links')
    args = parser.parse_args()
    count, pairs, size = share(args.stage, args.apply)
    print(f'{count} paths, {pairs} duplicate RPMs, {size} logical bytes, applied={args.apply}')
