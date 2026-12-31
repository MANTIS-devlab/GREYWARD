#!/usr/bin/env python3
"""Build one native icon theme and the matching Strata resource overlay.

The caller verifies the pinned upstream archive before extracting it. This
generator consumes only bounded embedded SVG assets, not arbitrary user files.
It never edits the upstream ELF, the host theme or any runtime configuration.
"""
import argparse
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

NS = 'http://www.w3.org/2000/svg'
ET.register_namespace('', NS)


def svg_body(path):
    data = path.read_bytes()
    if len(data) > 65536 or b'<!DOCTYPE' in data or b'<!ENTITY' in data:
        raise ValueError('Unsupported icon input: ' + path.name)
    root = ET.fromstring(data)
    if root.tag != '{'+NS+'}svg':
        raise ValueError('Not an SVG: '+path.name)
    for element in root.iter():
        if element.tag.rsplit('}',1)[-1] in ('script','image','foreignObject'):
            raise ValueError('External or active SVG content')
        if any(key.rsplit('}',1)[-1] == 'href' for key in element.attrib):
            raise ValueError('External SVG reference')
    return root, ''.join(ET.tostring(child,encoding='unicode') for child in root)


def svg(body):
    return f'<svg xmlns="{NS}" width="24" height="24" viewBox="0 0 24 24">{body}</svg>\n'


def action_dirs(source):
    # Rune ships a partial legacy directory for packaging. Prefer the
    # actual compiled icon catalogue, even if both layouts are present.
    rune = source/'crates/strata-kit/icons'
    if (rune/'lucide').is_dir():
        return tuple(rune/name for name in ('lucide', 'lucide-extra', 'own'))
    return (source/'data/icons/scalable/actions',)


def glyph(source, name, color='#e0e7ea'):
    # Content marks avoid drawing a second document inside the document frame.
    marks={
        'no-entry':'<circle cx="12" cy="12" r="9"/><path d="M7 12h10"/>',
        'file':'<path d="M3 7h18M3 12h18M3 17h18"/>',
        'file-text':'<path d="M5 6h10M5 12h14M5 18h11"/>',
        'file-code':'<path d="m9 6-6 6 6 6m6-12 6 6-6 6"/>',
        'file-terminal':'<path d="m4 5 6 6-6 6m9 1h7"/>',
        'file-spreadsheet':'<rect x="4" y="4" width="16" height="16" rx="1"/><path d="M4 10h16M10 4v16M4 15h16"/>',
        'file-archive':'<path d="M9 3h6v4H9v4h6v4H9v5h6v-5M12 3v17"/>',
        'database':'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v13c0 4 16 4 16 0V5M4 11c0 4 16 4 16 0"/>',
        'pdf':'<path d="M2 18V6h4a3 3 0 0 1 0 6H2m8 6V6h2c5 0 5 12 0 12Zm10 0V6h4m-4 6h3"/>',
    }
    if name in marks:
        return f'<g fill="none" stroke="{color}" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">{marks[name]}</g>'
    path = next((directory/f'strata-{name}.svg' for directory in action_dirs(source)
                 if (directory/f'strata-{name}.svg').is_file()), None)
    if path is None:
        raise ValueError(f'Upstream icon not found: {name}')
    _,body = svg_body(path)
    # Explicit child strokes also survive Strata's folder-badge composition.
    return f'<g color="{color}" fill="none" stroke="{color}" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">{body}</g>'


def folder(identity, badge=''):
    """Keep the original SVG bytes for the launcher and unmarked directories."""
    if not badge:
        return identity
    body, end, tail = identity.rpartition('</svg>')
    if not end or tail.strip():
        raise ValueError('Missing folder closing tag')
    return body + f'<g transform="translate(6.95 9.35) scale(.42)">{badge}</g>' + end + tail


def access_folder(name, size=48):
    """Use distinct silhouettes for a denied directory and verified protection."""
    if name == 'folder-denied':
        return svg("""
  <title>Access denied</title>
  <defs>
    <linearGradient id="slate" x2="0" y2="1">
      <stop stop-color="#899BA7"/><stop offset="1" stop-color="#495B69"/>
    </linearGradient>
  </defs>
  <path d="M1.5 5Q1.5 3 3.5 3H9L12.5 5H20.5Q22.5 5 22.5 7V19H1.5Z" fill="#435563" stroke="#9DAFB8" stroke-width=".4"/>
  <path d="M3 9V7Q3 6 4 6H20Q21 6 21 7V11H3Z" fill="#BFCCD2"/>
  <path d="M1.1 11.6Q1 10 2.7 10H10L14.3 7.5H21.3Q23 7.5 22.9 9.2L22.4 19Q22.3 21 20.4 21H3.6Q1.7 21 1.6 19Z" fill="url(#slate)" stroke="#ADBCC6" stroke-width=".45"/>
  <circle cx="18" cy="17.5" r="5" fill="#9A474D" stroke="#F2EDEE" stroke-width=".8"/>
  <path d="M14.8 17.5H21.2" stroke="#FFF" stroke-width="1.85"/>
""")
    if name not in ('folder-locked', 'folder-unlocked'):
        raise ValueError(f'Unsupported folder access state: {name}')

    # One 96-unit drawing on the standard 24-unit canvas. Keep the plate
    # fixed and swing the shackle left. Small rows need a wider, solid mark.
    closed = name == 'folder-locked'
    if size <= 16:
        arc = 'M51 58V48a12 12 0 0 1 24 0V58' if closed else 'M51 58V49a11 11 0 0 0-22 0V54'
        lock = f"""
    <path d="{arc}" stroke="#f3f6f9" stroke-width="7" fill="none"/>
    <rect x="45" y="54" width="36" height="22" rx="4" fill="#e1e9f1"/>"""
    elif size <= 32:
        arc = 'M54 55V49a10 10 0 0 1 20 0V55' if closed else 'M54 55V49a10 10 0 0 0-20 0V52'
        lock = f"""
    <path d="{arc}" stroke="#edf2f6" stroke-width="6" fill="none"/>
    <path d="M52 52H76Q80 52 80 56V72Q80 76 76 76H52Q48 76 48 72V56Q48 52 52 52ZM62 60V68H66V60Z" fill="#e1e9f1" fill-rule="evenodd"/>"""
    else:
        arc = 'M57 56V51.5a8 8 0 0 1 16 0V56' if closed else 'M57 56V49a8 8 0 0 0-16 0V53'
        plate = 'M54 55H76Q78 55 78 57V72Q78 74 76 74H54Q52 74 52 72V57Q52 55 54 55ZM65 60.5A1.85 1.85 0 0 0 63.15 62.35V66.65A1.85 1.85 0 0 0 66.85 66.65V62.35A1.85 1.85 0 0 0 65 60.5Z'
        lock = f"""
    <g transform="translate(0 1.15)">
      <path d="{arc}" stroke="#273846" stroke-width="4" fill="none"/>
      <path d="{plate}" fill-rule="evenodd" fill="#273846"/>
    </g>
    <path d="{arc}" stroke="#e2e9ee" stroke-width="4" fill="none"/>
    <path d="{plate}" fill-rule="evenodd" fill="url(#sp-silver)"/>"""
    return svg(f"""
  <title>{'Locked' if closed else 'Unlocked'}</title>
  <defs>
    <linearGradient id="sp-back" x1="0" y1="0" x2=".12" y2=".6">
      <stop stop-color="#80909d"/><stop offset=".18" stop-color="#5a6c7b"/><stop offset=".54" stop-color="#354451"/><stop offset="1" stop-color="#17222c"/>
    </linearGradient>
    <linearGradient id="sp-paper" x2=".03" y2="1">
      <stop stop-color="#f0f3f4"/><stop offset=".48" stop-color="#c5cfd7"/><stop offset="1" stop-color="#8896a3"/>
    </linearGradient>
    <linearGradient id="sp-metal" x1=".26" y1="0" x2=".46" y2="1">
      <stop stop-color="#798c9d"/><stop offset=".18" stop-color="#6c8193"/><stop offset=".58" stop-color="#53697c"/><stop offset="1" stop-color="#405469"/>
    </linearGradient>
    <linearGradient id="sp-edge" x2=".23" y2="1">
      <stop stop-color="#d3dfe8"/><stop offset=".19" stop-color="#a1b3c2"/><stop offset=".8" stop-color="#677e92"/><stop offset="1" stop-color="#536779"/>
    </linearGradient>
    <linearGradient id="sp-silver" x1=".1" y1="0" x2=".58" y2="1">
      <stop stop-color="#fafbfc"/><stop offset=".7" stop-color="#dce4ea"/><stop offset="1" stop-color="#c6d1db"/>
    </linearGradient>
  </defs>
  <g transform="scale(.25)">
    <path fill="#10171e" d="M6 48H90L89 79Q88.5 85 83 85H13Q7.5 85 7 79Z"/>
    <path d="M6 76V18Q6 12 12 12H33Q35 12 37 13.4L45 18.6Q47 20 49 20H84Q90 20 90 26V76Z" fill="url(#sp-back)" stroke="#8495a4" stroke-width="1"/>
    <path d="M8 17.5Q8 13 13 13H33Q35 13 37 14.5L44.5 19.3" stroke="#d7e2ea" stroke-opacity=".46" fill="none" stroke-width=".92"/>
    <path d="M11 45V28Q11 24 15 24H81Q85 24 85 28V45" fill="url(#sp-paper)"/>
    <path d="M11 29H53L49 32H11" fill="#8496a5"/>
    <path d="M10 45V34Q10 30 14 30H77V45" fill="url(#sp-paper)"/>
    <path d="M6 46V42Q6 37.5 11 37.5H37Q40 37.5 42.6 36L53 30.2Q55.5 28.8 58 28.8H85Q89 28.8 89 34V51Z" fill="#192530" opacity=".24"/>
    <path d="M4.6 45.3Q4.35 39.5 10.1 39.5H37Q39.9 39.5 42.6 38.05L54.2 31.7Q56.5 30.5 59.2 30.5H86.1Q91.75 30.5 91.5 36.3L89.65 77.5Q89.4 83.5 83.4 83.5H12.4Q6.5 83.5 6.25 77.5Z" fill="url(#sp-metal)" stroke="url(#sp-edge)" stroke-width="1.1"/>
    <path d="M5.35 45Q5.25 40.3 10.35 40.3H37Q40.3 40.3 42.9 38.8L54.6 32.5Q56.7 31.3 59 31.3H86Q90.9 31.3 90.75 36.3" fill="none" stroke="#f2f7fb" stroke-opacity=".5" stroke-width=".75"/>
    <path d="M7.3 77.5Q7.5 82.45 12.5 82.45H83.25Q88.3 82.45 88.6 77.5" fill="none" stroke="#253343" stroke-opacity=".45" stroke-width=".65"/>{lock}
  </g>
""")


def document(p, kind, accent):
    """Object-specific silhouettes with a common northwest light and 24-unit grid."""
    edge, dark, silver = p['edge'], p['obsidian'], p['highlight']
    ink = '#244D72' if accent == p['blue'] else dark
    # Outline drawings rather than font-dependent labels. Only the PDF mark is type.
    if kind == 'image':
        return svg(f'''<defs>
<linearGradient id="sky" x2=".2" y2="1"><stop stop-color="#6A78A1"/><stop offset="1" stop-color="#CFBFD4"/></linearGradient>
</defs>
<rect x="2.6" y="3.5" width="18.8" height="16.5" rx="1.5" fill="#6F788C" transform="rotate(-9 12 12)"/>
<rect x="1.5" y="5" width="21" height="16" rx="1.4" fill="{silver}" stroke="{edge}" stroke-width=".4"/>
<path d="M3 6.5H21V18.5H3Z" fill="url(#sky)"/>
<circle cx="16.5" cy="10" r="2" fill="#FFEBC4"/>
<path d="M3 15.5 8 10 16.5 18.5H3Z" fill="#394766"/>
<path d="m8 10 3.3 3.3-3.1-1L6 13Z" fill="#E4EAEE"/>
<path d="M8 18.5 17 13 21 15V18.5Z" fill="#1B2A43"/>''')
    if kind == 'video':
        return svg(f'''<path d="M2 8H22V19Q22 21 20 21H4Q2 21 2 19Z" fill="{dark}" stroke="{edge}" stroke-width=".7"/>
<path d="M1.3 5.2 21 1.7 21.6 5.3 2 8.8Z" fill="{silver}"/>
<path d="M3 4.9 6.4 4.3 9.2 7.5 5.8 8.1ZM10 3.7 13.4 3.1 16.2 6.3 12.8 6.9ZM17 2.4 20.4 1.8 21.4 5.4 19.8 5.7Z" fill="#42516D"/>
<path d="M2.3 8H21.7V10H2.3Z" fill="{accent}"/>
<path d="M10 11.6 16.6 15.2 10 18.8Z" fill="{silver}"/>''')
    if kind == 'audio-lines':
        return svg(f'''<circle cx="11" cy="13" r="9.5" fill="{dark}" stroke="{edge}" stroke-width=".6"/>
<circle cx="11" cy="13" r="7" stroke="#394857" fill="none" stroke-width=".65"/>
<path d="M9 10V4.5L22 1.5V15C22 19 14.8 20 14.8 16.4C14.8 14.1 17.4 13 20 13.25V7L11 9V18C11 22 3.8 23 3.8 19.4C3.8 17.1 6.4 16 9 16.25Z" fill="#93D7C2" stroke="#C8EBE1" stroke-width=".45"/>''')
    if kind == 'presentation':
        return svg(f'''<path d="M12 14V19M7 22 12 18 17 22" stroke="{edge}" stroke-width="1.7" fill="none" stroke-linecap="round"/>
<path d="M3 5H21V17.5H3Z" fill="#E8DFD2"/>
<path d="M6 15V11H8.5V15ZM10.5 15V8H13V15ZM15 15V10H17.5V15Z" fill="#92502B"/>
<path d="M2 3H22V6H2Z" fill="{accent}"/><path d="M2 3H22" stroke="#FFE5C8" stroke-width=".6"/>''')
    if kind == 'file-archive':
        return svg('''<path d="M4 3.5 7 1.5H20V20.5L17 22H4Z" fill="#996034"/>
<path d="M4 3.5 7 1.5H20L17 3.5Z" fill="#F2D8A7"/>
<path d="M3.5 4H18V22H3.5Z" fill="#D5A76D"/>
<path d="M9 3.5V6H12V8.5H9V11H12V13.5H9V16M12 3.5 15 1.5" fill="none" stroke="#513B2E" stroke-width="2.1"/>
<path d="M8 13.5H13L14 20H7Z" fill="#384957" stroke="#FAF1D2" stroke-width=".7"/>
<path d="M9 18H12" stroke="#DEE7EB" stroke-width="1.2"/>''')
    if kind == 'package-open':
        return svg('''<path d="M1.6 6.8 12 1 22.4 6.8 12 13Z" fill="#F9D7AC"/>
<path d="M1.6 6.8 12 13V23L1.6 17Z" fill="#CE9966"/>
<path d="M22.4 6.8 12 13V23L22.4 17Z" fill="#926343"/>
<path d="M5.5 4.6 8.4 3 19 9V13L16 14.8V10.8Z" fill="#61493D"/>
<path d="M3.7 13.1 8 15.5V18L3.7 15.6Z" fill="#F8E7C8"/>''')
    if kind == 'database':
        return svg(''.join(f'''<path d="M3 {y}v4a9 3.3 0 0 0 18 0v-4Z" fill="#6887A2" stroke="#233447" stroke-width=".6"/>
<ellipse cx="12" cy="{y}" rx="9" ry="3.3" fill="{silver}" stroke="{edge}" stroke-width=".45"/>
<path d="M6 {y+3}v2.5" stroke="#A3C7DA" stroke-width="1.6"/>''' for y in (15, 10, 5)))
    if kind in ('app-window', 'terminal'):
        # A detached outbound arrow identifies an executable shortcut. No trust
        # badge is inferred from its name. Trusted apps have their own artwork.
        mark = ('''<path d="M1.5 22V18C2 12.8 5 11 10 11V8L16 13L10 18V15Q5 15 1.5 22Z" fill="#F2C98C" stroke="#18212C" stroke-width=".7"/>'''
                if kind == 'app-window' else
                '''<path d="M6 10 10 13.5 6 17M12 17H17" fill="none" stroke="#F2C98C" stroke-width="1.9" stroke-linejoin="round"/>''')
        return svg(f'''<rect x="2" y="4" width="20" height="16" rx="1.5" fill="{dark}" stroke="{edge}" stroke-width=".75"/>
<path d="M2 7V5Q2 3 4 3H20Q22 3 22 5V7Z" fill="{accent}"/>
<circle cx="5" cy="5" r=".8" fill="{dark}"/><circle cx="8" cy="5" r=".8" fill="{dark}"/>{mark}''')

    # A paper fold is reserved for documents. Margins survive the 16 px raster.
    body = {
        'file': '',
        'file-text': f'<path d="M6.5 7H12M6.5 11H17.5M6.5 14.5H17.5M6.5 18H14" fill="none" stroke="{ink}" stroke-width="1.45"/>',
        'file-code': '<path d="m9 10-3.5 3.5L9 17M15 10l3.5 3.5L15 17M13.5 8 10.5 19" fill="none" stroke="#6D4021" stroke-width="1.6" stroke-linejoin="round"/>',
        'file-terminal': '<path d="M4.2 9H19.8V19H4.2Z" fill="#293743"/><path d="M6.7 11 10 14 6.7 17M12 17H17" stroke="#FFD7A1" stroke-width="1.5" fill="none"/>',
        'file-spreadsheet': '<path d="M5.8 8.6H18.2V19.4H5.8ZM6 12H18M6 15.5H18M10.5 8.5V19" fill="none" stroke="#24583E" stroke-width="1.25"/><path d="M5.5 8H18.5V11H5.5Z" fill="#36765D"/>',
        'cog': '<path d="M6 11H18M6 16.5H18M9.5 8.5V13.5M14.5 14V19" stroke="#294D69" stroke-width="1.8" fill="none"/>',
        'file-type': '<path d="M5.5 12V8H18.5V12H17L16 10H13.3V17.4L15.5 18V19H8.5V18L10.7 17.4V10H8L7 12Z" fill="#283D54"/>',
        'pdf': '<path d="M2 10H22V20H2Z" fill="#9C3A4B"/><path d="M5 18V12H7A1.5 1.5 0 0 1 7 15H5M11 18V12H12C15 12 15 18 12 18ZM17 18V12H20M17 15H19.5" stroke="#FFF5ED" fill="none" stroke-width="1.2" stroke-linejoin="round"/>',
        'key': '<circle cx="10" cy="12" r="3.6" stroke="#24583E" fill="none" stroke-width="2"/><path d="M12 14 17 19M13.5 15.5 16 13" stroke="#24583E" fill="none" stroke-width="2"/>',
    }['file-code' if kind == 'code-xml' else kind]
    if kind == 'file-text' and accent == p['blue']:
        body += '<path d="M4 2H14.5V4.5H4Z" fill="#527FA7"/>'
    return svg(f'''<defs><linearGradient id="paper" x2=".2" y2="1">
<stop stop-color="{silver}"/><stop offset="1" stop-color="{p['paper']}"/></linearGradient></defs>
<path d="M4 2H14.5L20 7.5V22H4Z" fill="url(#paper)" stroke="{edge}" stroke-width=".45"/>
<path d="M4 2H14.5L20 7.5V22H4Z" fill="{accent}" opacity=".22"/>
<path d="M14.5 2V7.5H20" fill="{accent}"/>
<path d="M14.5 2V7.5H20" stroke="#233A47" opacity=".35" stroke-width=".4" fill="none"/>
{body}''')


def wastebasket(p, full):
    """An open metal basket. Paper and a warm rim distinguish the full state."""
    paper = f'''<path d="M4.6 6.5 5.7 .6l7.2 1.5-1.2 6.4Z" fill="{p['paperShade']}"/>
<path d="M10 6.8 9.4 3.2 16.7 .6l2.1 1L20 6l-7 2Z" fill="{p['paper']}"/>
<path d="M16.7.6l.6 1.8 1.5-.8Z" fill="{p['muted']}"/>
<path d="M5 6.3 8 3.2l7.4 2.6 2 1.2-5 1Z" fill="{p['highlight']}"/>''' if full else ''
    rim = p['amber' if full else 'highlight']
    return svg(f'''<defs>
<linearGradient id="metal">
<stop stop-color="{p['slate']}"/><stop offset=".14" stop-color="{p['edge']}"/>
<stop offset=".32" stop-color="{p['paper']}"/><stop offset=".69" stop-color="{p['muted']}"/>
<stop offset=".89" stop-color="{p['slate']}"/><stop offset="1" stop-color="{p['edge']}"/>
</linearGradient>
<linearGradient id="inside" x2="0" y2="1">
<stop stop-color="{p['obsidianShade']}"/><stop offset="1" stop-color="{p['slate']}"/>
</linearGradient>
</defs>
<path d="M3.3 5.2 5.1 20c.4 3.9 13.4 3.9 13.8 0l1.8-14.8Z" fill="url(#metal)" stroke="{p['edge']}" stroke-width=".5"/>
<path d="M4 8.2c3.4 2.4 12.6 2.4 16 0" fill="none" stroke="{p['obsidian']}" stroke-width=".85" opacity=".45"/>
<g fill="none" stroke="{p['obsidian']}" stroke-width="1.45" stroke-linecap="round" opacity=".84">
<path d="m6.8 10.6.85 8.15M10.25 11.4l.25 8.25M13.75 11.4l-.25 8.25M17.2 10.6l-.85 8.15"/>
</g>
<ellipse cx="12" cy="5.6" rx="9" ry="3" fill="url(#inside)" stroke="{p['edge']}" stroke-width=".95"/>
{paper}
<path d="M3 5.6c0 4 18 4 18 0" fill="none" stroke="{rim}" stroke-width="{1.6 if full else 1.2}" stroke-linecap="round"/>''')


def device(p, name):
    """Separate hardware silhouettes. Never depend on a colored dot to identify a drive."""
    if name.startswith('user-trash'):
        return wastebasket(p, full=name == 'user-trash-full')
    if name in ('drive-removable-media', 'drive-removable-media-usb', 'media-removable'):
        return svg('''<path d="M7.5 9V1H16.5V9Z" fill="#CBD5DB" stroke="#718494" stroke-width=".5"/>
<path d="M9 3H11V5H9ZM13 3H15V5H13Z" fill="#384951"/>
<rect x="5" y="7.5" width="14" height="15" rx="2.5" fill="#607D96" stroke="#ADC8DA" stroke-width=".6"/>
<path d="M6.5 10H17.5V19Q17.5 21 15.5 21H8.5Q6.5 21 6.5 19Z" fill="#2D455A"/>
<path d="M10 18H14" stroke="#A3DACA" stroke-linecap="round" stroke-width="1.3"/>''')
    if name.startswith('drive-harddisk'):
        return svg('''<path d="M1 14 4.7 4Q5 3 6.4 3H17.6Q19 3 19.3 4L23 14Z" fill="#C5D1D8"/>
<path d="M19.2 4 22.7 14H12Z" fill="#ADBEC8"/>
<rect x="1.25" y="13" width="21.5" height="7.5" rx="2" fill="#425360" stroke="#D3E2EA" stroke-width=".6"/>
<rect x="2.5" y="14" width="19" height="5" rx="1.4" fill="#1B2B38"/>
<path d="M5 16.5H10" stroke="#8CA5B6" stroke-width="1.3" stroke-linecap="round"/>
<circle cx="18.2" cy="16.5" r="1.25" fill="#9DDDC4"/>''')
    if name == 'media-optical':
        return svg('''<defs><linearGradient id="disc" x2=".8" y2="1">
<stop stop-color="#D1DDE6"/><stop offset=".27" stop-color="#98B5CB"/><stop offset=".48" stop-color="#F2F6FB"/>
<stop offset=".78" stop-color="#8294A7"/><stop offset="1" stop-color="#D8CDD9"/></linearGradient></defs>
<path d="M12 1.5a10.5 10.5 0 1 0 .01 0M12 9a3 3 0 1 1-.01 0" fill-rule="evenodd" fill="url(#disc)" stroke="#B6CBDA" stroke-width=".45"/>
<path d="M2.4 8.5 8 10.5 10.5 8 8 2.6M21.5 15 16 13.5 13.5 16 16 21.3" fill="#FFFFFF" opacity=".5"/>
<circle cx="12" cy="12" r="4.25" stroke="#73899B" stroke-width=".75" fill="none"/>''')
    if name == 'computer':
        return svg('''<path d="M10 14H14L15 20H18V21.5H6V20H9Z" fill="#AEBFCA"/>
<rect x="1.5" y="3" width="21" height="14.5" rx="1.6" fill="#243746" stroke="#C1D0DB" stroke-width="1.2"/>
<path d="M2.65 15.5 8.5 9 12 13 16 8.5 21.35 13V15.5Z" fill="#5A7C97"/>
<path d="M2.65 15.5 9 13.5 13 15 21.35 10V15.5Z" fill="#85A8BE"/>''')
    if name in ('network-server', 'network-workgroup', 'network-wired'):
        return svg(''.join(f'''<rect x="2.5" y="{y}" width="19" height="5.6" rx=".8" fill="#2D4152" stroke="#A7BBC9" stroke-width=".75"/>
<path d="M5 {y+2.8}h7" stroke="#7D97A9" stroke-width="1.4"/>
<circle cx="18" cy="{y+2.8}" r="1.15" fill="#A3DAC4"/>''' for y in (2, 9.2, 16.4)))
    raise ValueError('Missing device artwork for ' + name)


def generate(catalog, upstream, destination):
    model=json.loads(catalog.read_text())
    if model['schema'] != 'greyward.icon-family/v1':
        raise ValueError('Unsupported icon catalog')
    if destination.exists():
        raise ValueError('Use a new output directory')
    p=model['palette']
    theme=destination/'theme/Greyward'
    overlay=destination/'strata'
    written={}

    def write(path, content):
        path.parent.mkdir(parents=True,exist_ok=True)
        data=content.encode() if isinstance(content,str) else content
        path.write_bytes(data)
        written[path.relative_to(destination).as_posix()]=hashlib.sha256(data).hexdigest()

    source=catalog.parent/'greyward-files.svg'
    root,_=svg_body(source)
    if root.get('viewBox') != '0 0 24 24':
        raise ValueError('Folder badges require a 24-unit viewBox')
    identity=source.read_text(encoding='utf-8')
    for name,badge in model['folderBadges'].items():
        if name in ('folder-locked', 'folder-unlocked', 'folder-denied'):
            content = access_folder(name)
        else:
            content = folder(identity, glyph(upstream, badge, p["highlight"]) if badge else '')
        write(theme/'scalable/places'/f'{name}.svg', content)
        write(theme/'scalable/places'/f'{name}-symbolic.svg', svg(glyph(upstream,badge or 'folder')))
    for name,(badge,color) in model['mimeTypes'].items():
        write(theme/'scalable/mimetypes'/f'{name}.svg',document(p,badge,p[color]))
    for name in model['objects']:
        write(theme/'scalable/devices'/f'{name}.svg',device(p,name))

    # Shared upstream action shapes; neutral Platinum treatment. Rich folder/file
    # assets replace only object icons; each unrelated action keeps its own glyph.
    document_kinds={'file-text':'muted','file-code':'amber','file-terminal':'amber',
        'file-spreadsheet':'green','file-archive':'amber','file-type':'blue',
        'image':'violet','audio-lines':'green','video':'violet','presentation':'amber'}
    folder_names={'folder':None,'folder-open':None,'folder-archive':'file-archive',
                  'folder-input':'arrow-down','folder-output':'arrow-up','folder-plus':'plus'}
    actions = {path.name: path for directory in action_dirs(upstream)
               for path in directory.glob('*.svg')}
    for path in sorted(actions.values(), key=lambda path: path.name):
        name=path.stem.removeprefix('strata-')
        root,body=svg_body(path)
        if name in folder_names:
            badge=folder_names[name]
            content=folder(identity, glyph(upstream,badge, p["highlight"]) if badge else '')
        elif name in document_kinds:
            content=document(p,name,p[document_kinds[name]])
        else:
            # Preserve upstream geometry and separate function identities.
            color=p['obsidian'] if name=='check-on-primary' else p['text']
            children=list(root)
            for child in children:
                root.remove(child)
            group=ET.SubElement(root,'{'+NS+'}g',{'stroke':color,'color':color,'stroke-width':'2.1'})
            for child in children:
                group.append(child)
            root.set('stroke',color)
            root.set('stroke-width','2.1')
            content=ET.tostring(root,encoding='unicode')+'\n'
        write(overlay/'icons/scalable/actions'/path.name,content)
        write(theme/'scalable/actions'/f'{name}.svg',content)
        write(theme/'scalable/actions'/f'{name}-symbolic.svg',svg(glyph(upstream,name)))

    # Strata resolves many filenames through its own extension catalog instead
    # of the native MIME theme. Resolve those names to the SAME complete asset;
    # framing the old Catppuccin logos still produced a second visual language.
    kinds=model['strataFileKinds']
    catppuccin_dir = upstream/'data/icons/catppuccin'
    if not catppuccin_dir.is_dir():
        catppuccin_dir = upstream/'crates/strata-kit/icons/catppuccin'
    for path in sorted(catppuccin_dir.glob('*.svg')):
        svg_body(path)
        name=path.stem.removeprefix('strata-ctp-')
        kind=kinds['overrides'].get(name,kinds['default'])
        badge,color=model['mimeTypes'][kind]
        content=document(p,badge,p[color])
        write(overlay/'icons/catppuccin'/path.name,content)

    # GTK can resolve the embedded application icon before the installed theme.
    # Cover that resource too; the previous overlay left Strata's old logo here.
    write(overlay/'icons/scalable/apps/io.github.lgse.Strata.svg',identity)
    write(theme/'scalable/apps/io.github.lgse.Strata.svg',identity)
    write(theme/'scalable/apps/greyward-files.svg',identity)

    # Qt selects the exact desktop size. Rune embeds the same three optical
    # weights and chooses by logical size, independent of display scale.
    fixed = (16, 24, 32)
    for size in fixed:
        for name in ('folder-locked', 'folder-unlocked'):
            write(theme/f'{size}x{size}/places/{name}.svg', access_folder(name, size))
    directories=[f'{size}x{size}/places' for size in fixed]
    directories+=['scalable/'+x for x in ('places','mimetypes','devices','actions','apps')]
    index='[Icon Theme]\nName=Greyward\nComment=GREYWARD Obsidian / Platinum\nInherits=breeze-dark,Adwaita,hicolor\nDirectories='+','.join(directories)+'\n'
    for directory in directories:
        if not directory.startswith('scalable/'):
            size = directory.split('x', 1)[0]
            index += f'\n[{directory}]\nSize={size}\nType=Fixed\nContext=Places\n'
            continue
        context={'places':'Places','mimetypes':'MimeTypes','devices':'Devices','actions':'Actions','apps':'Applications'}[directory.rsplit('/',1)[1]]
        index+=f'\n[{directory}]\nSize=48\nMinSize=16\nMaxSize=512\nType=Scalable\nContext={context}\n'
    write(theme/'index.theme',index)
    write(destination/'LICENSES/Lucide-Feather.txt',(upstream/'data/licenses/Lucide-ISC.txt').read_bytes())
    write(destination/'LICENSES/Catppuccin.txt',(upstream/'data/licenses/Catppuccin-VSCode-Icons-MIT.txt').read_bytes())
    receipt={'schema':'greyward.generated-icon-family/v1','catalogSha256':hashlib.sha256(catalog.read_bytes()).hexdigest(),'files':written}
    (destination/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    return {'files':len(written),'theme':str(theme),'overlay':str(overlay)}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog',type=Path,required=True)
    parser.add_argument('--upstream',type=Path,required=True)
    parser.add_argument('--destination',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(generate(args.catalog,args.upstream,args.destination)))
