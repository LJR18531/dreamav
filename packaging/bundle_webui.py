"""Freeze the ordered, local CSS and JS into the release page. No network requests."""
from __future__ import annotations

import gzip
import re
import sys
from pathlib import Path

STYLE = re.compile(r'<link\s+rel="stylesheet"\s+href="([\w.-]+\.css)"\s*/?>')
SCRIPT = re.compile(r'<script\s+src="([\w.-]+\.js)"></script>')


def build(directory: Path) -> bytes:
    page = (directory / 'index.html').read_text(encoding='utf-8-sig')
    names: set[str] = set()

    def embed(match: re.Match[str]) -> str:
        name = match[1]
        tag = 'style' if name.endswith('.css') else 'script'
        source = (directory / name).read_text(encoding='utf-8-sig')
        if not source.strip() or f'</{tag}' in source.lower() or name in names:
            raise ValueError(f'Invalid or duplicate WebUI asset: {name}')
        names.add(name)
        return f'<{tag} data-asset="{name}">\n{source}\n</{tag}>'

    page = SCRIPT.sub(embed, STYLE.sub(embed, page))
    if not {'style.css', 'app.js'} <= names or re.search(r'<(?:link\b[^>]*stylesheet|script\b[^>]*\bsrc=)', page, re.IGNORECASE):
        raise ValueError('WebUI must contain all local styles and scripts in document order')
    return page.encode('utf-8')


if __name__ == '__main__':
    root = Path(sys.argv[1]) / '_internal' / 'dreamav' / 'gui_web' / 'webui'
    data = build(root)
    # Retain originals for individual asset requests and diagnostics. Never
    # modify the working tree, or combine files from two concurrent builds.
    with (root / 'desktop.html.gz').open('xb') as f:
        f.write(gzip.compress(data, compresslevel=7, mtime=0))
    print(f'WebUI: {len(data)} bytes, one document')
