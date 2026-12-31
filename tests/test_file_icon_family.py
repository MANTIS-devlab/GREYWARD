"""Shared vector catalog and scoped launch boundaries, no desktop mutations."""
import importlib.util
import hashlib
import json
import re
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location('file_icon_family',ROOT/'tools/generate-file-icons.py')
icons=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(icons)
CATALOG=ROOT/'branding/source/greyward-icon-family.json'


class FileIconFamily(unittest.TestCase):
    def test_extension_resources_and_native_mime_icons_use_identical_artwork(self):
        model=json.loads(CATALOG.read_text())
        with tempfile.TemporaryDirectory() as directory:
            upstream=Path(directory)/'upstream'
            actions=upstream/'data/icons/scalable/actions'
            actions.mkdir(parents=True)
            # Non-original geometry makes any old-extension carryover visible.
            simple=icons.svg('<path d="M1 1h2"/>')
            required={x for x in model['folderBadges'].values() if x}
            required.update(x[0] for x in model['mimeTypes'].values())
            required.update(x[0] for x in model['objects'].values())
            required.update(('folder','folder-open'))
            required.update(('arrow-down','arrow-up','plus'))
            for name in required:
                (actions/f'strata-{name}.svg').write_text(simple)
            extensions=upstream/'data/icons/catppuccin'
            extensions.mkdir()
            names=('python','rust','markdown','readme','config','bash','database','unfamiliar-language')
            for name in names:
                (extensions/f'strata-ctp-{name}.svg').write_text(icons.svg('<circle cx="2" cy="2" r="1" fill="#ff00ff"/>'))
            licenses=upstream/'data/licenses'
            licenses.mkdir()
            for name in ('Lucide-ISC.txt','Catppuccin-VSCode-Icons-MIT.txt'):
                (licenses/name).write_text('Synthetic test notice')
            destination=Path(directory)/'generated'
            icons.generate(CATALOG,upstream,destination)
            for name in names:
                kind=model['strataFileKinds']['overrides'].get(name,model['strataFileKinds']['default'])
                native=destination/'theme/Greyward/scalable/mimetypes'/f'{kind}.svg'
                resource=destination/'strata/icons/catppuccin'/f'strata-ctp-{name}.svg'
                self.assertEqual(native.read_bytes(),resource.read_bytes(),name)
                self.assertNotIn(b'#ff00ff',resource.read_bytes())
            original=(ROOT/'branding/source/greyward-files.svg').read_bytes()
            self.assertEqual(original,(destination/'strata/icons/scalable/apps/io.github.lgse.Strata.svg').read_bytes())
            theme=destination/'theme/Greyward/scalable'
            bins = []
            for state in ('user-trash', 'user-trash-full'):
                basket = ET.parse(theme / 'devices' / (state + '.svg')).getroot()
                self.assertEqual(basket.get('viewBox'), '0 0 24 24')
                self.assertIsNone(basket.find('.//{*}rect'), 'Trash should have no tile')
                self.assertIsNotNone(basket.find('.//{*}ellipse'))
                bins.append({p.get('d') for p in basket.iterfind('.//{*}path')})
            self.assertLess(bins[0], bins[1], 'A full basket adds paper even without colour')
            for alias in ('apps/io.github.lgse.Strata','apps/greyward-files','places/folder',
                          'places/folder-open','places/inode-directory','actions/folder','actions/folder-open'):
                self.assertEqual(original,(theme/(alias+'.svg')).read_bytes(),alias)
            for name in ('folder','folder-open'):
                path=destination/'strata/icons/scalable/actions'/f'strata-{name}.svg'
                self.assertEqual(original,path.read_bytes())
            self.check_access_folders(theme/'places')
            home=(theme/'places/user-home.svg').read_bytes()
            self.assertTrue(home.startswith(original.split(b'</svg>')[0]))
            self.assertNotEqual(home,original)

    def check_access_folders(self, places):
        # The clasp has to move even when all colours are removed. A plain
        # permission error must also remain distinct from either lock state.
        shapes = {}
        for state, label in (('locked', 'Locked'), ('unlocked', 'Unlocked'),
                             ('denied', 'Access denied')):
            path = places / f'folder-{state}.svg'
            root, _ = icons.svg_body(path)
            self.assertEqual(root.get('viewBox'), '0 0 24 24')
            self.assertEqual(root.findtext('{*}title'), label)
            shapes[state] = {node.get('d') for node in root.iterfind('.//{*}path')}
            self.assertTrue(shapes[state])
            icons.svg_body(places / f'folder-{state}-symbolic.svg')
        self.assertTrue(shapes['locked'] - shapes['unlocked'])
        self.assertTrue(shapes['unlocked'] - shapes['locked'])
        case = shapes['locked'] & shapes['unlocked']
        self.assertTrue(case)
        self.assertTrue(case - shapes['denied'])
        self.assertTrue(shapes['denied'] - shapes['locked'] - shapes['unlocked'])

        # Exact-size directories precede the scalable fallback in Qt.
        theme = places.parents[1]
        index = (theme / 'index.theme').read_text()
        order = next(line for line in index.splitlines() if line.startswith('Directories='))
        for size in (16, 24, 32):
            directory = f'{size}x{size}/places'
            self.assertLess(order.index(directory), order.index('scalable/places'))
            self.assertIn(f'[{directory}]\nSize={size}\nType=Fixed\nContext=Places', index)
            for state in ('locked', 'unlocked'):
                path = theme / directory / f'folder-{state}.svg'
                icons.svg_body(path)
                self.assertEqual(path.read_text(), icons.access_folder('folder-' + state, size))

    def test_protected_folder_shackles_are_visible_without_colour(self):
        for size in (16, 24, 32, 48, 64):
            with self.subTest(size=size):
                locked, opened = (ET.fromstring(icons.access_folder('folder-' + state, size))
                                  for state in ('locked', 'unlocked'))
                # Both states use the same material. Only the shape of the
                # shackle changes, including its shadow if present.
                pairs = zip(locked.iterfind('.//{*}path'), opened.iterfind('.//{*}path'),
                            strict=True)
                moved = [(a, b) for a, b in pairs if a.get('d') != b.get('d')]
                self.assertTrue(moved)
                for a, b in moved:
                    self.assertIsNotNone(a.get('stroke'))
                    self.assertEqual(a.get('stroke'), b.get('stroke'))
                    self.assertGreater(float(a.get('stroke-width')), 0)
                    self.assertEqual(a.get('stroke-width'), b.get('stroke-width'))
                self.assertEqual({a.get('d') for a, _ in moved}, {moved[0][0].get('d')})
                self.assertEqual({b.get('d') for _, b in moved}, {moved[0][1].get('d')})

    def test_folder_states_remain_distinct_at_listing_sizes(self):
        try:
            import cairo
            import gi
            gi.require_version('Rsvg', '2.0')
            from gi.repository import Rsvg
        except (ImportError, ValueError):
            self.skipTest("Requires librsvg and pycairo")

        def render(state, size):
            svg = icons.access_folder('folder-' + state, size).encode()
            handle = Rsvg.Handle.new_from_data(svg)
            surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, size, size)
            rect = Rsvg.Rectangle()
            rect.width = rect.height = size
            handle.render_document(cairo.Context(surface), rect)
            surface.flush()
            # Measure the two sides of the actual shackle, excluding the
            # fixed plate and the papers at the top of the folder.
            pixels = memoryview(surface.get_data()).cast('I')
            return {(x, y): sum(pixels[y * size + x].to_bytes(4, 'little')[:3]) // 3
                    for y in range(size // 3, (size * 7 + 11) // 12)
                    for x in range(size // 5, size * 5 // 6)}

        for size in (16, 24, 32, 48, 64):
            with self.subTest(size=size):
                locked, opened = (render(s, size) for s in ('locked', 'unlocked'))
                pivot = round(size * .59)  # shackle hinge on the left of the plate
                gained = sum(opened[pos] - v > 40 for pos, v in locked.items() if pos[0] < pivot)
                lost = sum(v - opened[pos] > 40 for pos, v in locked.items() if pos[0] >= pivot)
                self.assertGreaterEqual(min(gained, lost), max(4, len(locked) * .045))

    def test_default_mime_badge_has_visible_ink_without_an_upstream_file_symbol(self):
        color = json.loads(CATALOG.read_text())['palette']['muted']
        mark = ET.fromstring(icons.glyph(ROOT, 'file', color))
        self.assertEqual(mark.get('stroke'), color)
        self.assertEqual(mark.get('fill'), 'none')

    def test_shared_folder_and_document_frames_are_bounded_valid_vectors(self):
        model=json.loads(CATALOG.read_text())
        palette=model['palette']
        identity=(CATALOG.parent/'greyward-files.svg').read_text()
        for content in (icons.folder(identity),icons.document(palette,'file-text',palette['blue']),icons.device(palette,'drive-harddisk')):
            root=ET.fromstring(content)
            self.assertEqual(root.attrib['viewBox'],'0 0 24 24')
            self.assertLess(len(content),65536)
            self.assertNotIn('filter=',content)
            self.assertNotIn('<image',content)
        self.assertNotEqual(icons.folder(identity),icons.document(palette,'file-text',palette['blue']))

    def test_catalog_covers_common_objects_without_reusing_unrelated_marks(self):
        model=json.loads(CATALOG.read_text())
        self.assertEqual(model['folderBadges']['folder'],None)
        self.assertEqual(model['folderBadges']['inode-directory'],None)
        self.assertEqual(model['folderBadges']['user-home'],'house')
        self.assertNotEqual(model['mimeTypes']['application-pdf'],model['mimeTypes']['text-x-generic'])
        self.assertNotEqual(model['mimeTypes']['application-zip'],model['mimeTypes']['image-png'])
        self.assertIn('application-vnd.oasis.opendocument.text',model['mimeTypes'])
        self.assertIn('drive-removable-media-usb',model['objects'])

    def test_strata_window_targets_are_local_and_independent_of_text_scale(self):
        delta = (ROOT / 'packaging/greyward-files/strata-window-controls.patch').read_text()
        patch = '\n'.join(line[1:] for line in delta.splitlines() if line.startswith(('+', ' ')))
        def size(name):
            return float(re.search(rf'const WINDOW_{name}: f32 = ([0-9.]+);', patch)[1])
        self.assertEqual(size('DISC'), 24)
        self.assertGreater(size('TARGET'), size('DISC'))
        self.assertGreaterEqual(size('BUTTON_GAP'), 2)
        self.assertEqual(size('TARGET') + size('BUTTON_GAP'), 32)
        self.assertRegex(patch, r'\.gap\(WINDOW_BUTTON_GAP\)[^;{}]*\.children\(controls\)')
        window = patch.split('fn window_button<', 1)[1].split('static WINDOW_MINIMIZE', 1)[0]
        for prop in ('.size(WINDOW_DISC, WINDOW_DISC)', '.radius(WINDOW_DISC / 2.0)',
                     '.side(WINDOW_TARGET)', '.hover_group_pointer()', '.press_group()',
                     '.on_press(on_press)', '.focus_ring(', '.help('):
            self.assertIn(prop, window)
        self.assertNotIn('control_spec(look)', window)
        self.assertNotIn('.border(', window)
        # Compare actual glyph paths, including the stroke, to the compositor artwork.
        for action, name in [('MINIMIZE','iconify'), ('MAXIMIZE','max'), ('CLOSE','close')]:
            definition = patch.split('static WINDOW_' + action + ':', 1)[1].split('};', 1)[0]
            self.assertIn('view: 24.0', definition)
            body = re.search(r'body: r#"(.*?)"#', definition)[1]
            native = (ROOT / f'environment/session/labwc/Greyward/{name}-active.svg').read_text()
            self.assertEqual(body, native.split('/>', 1)[1].split('</svg>')[0].replace('#eef1f4', 'currentColor'))
        # Compare actual hover and press colours with the native GTK controls.
        gtk = (ROOT / 'environment/production/blackbox/gtk.css').read_text()
        for kind, name in [('Minimize', 'minimize'), ('ToggleMaximize', 'maximize'), ('Close', 'close')]:
            states = re.search(rf'WindowAction::{kind} => \(0x(\w+), 0x(\w+)\)', window)
            for state, rgb in zip(('hover', 'active'), states.groups()):
                selector = f'button.{name}:{state} > image'
                rule = gtk.split(selector, 1)[1].split('}', 1)[0]
                self.assertIn(f'background-color: #{rgb};', rule)
        for action in ('MINIMIZE', 'MAXIMIZE', 'RESTORE', 'CLOSE'):
            self.assertIn('static WINDOW_' + action, patch)

    def test_compiled_icon_catalog_and_source_patch_closure_are_pinned(self):
        launcher=(ROOT/'environment/session/desktop/strata-launcher').read_text()
        self.assertIn('STRATA_PREVIEW_SANDBOX=oneshot', launcher)
        self.assertNotIn('G_RESOURCE_OVERLAYS', launcher)
        spec=(ROOT/'packaging/greyward-files/greyward-files.spec').read_text()
        self.assertIn('Built executable changed during packaging',spec)
        self.assertIn('cargo build --release --frozen --offline',spec)
        self.assertIn('crates/strata-kit/icons/greyward', spec)
        self.assertIn('-p strata-kit --lib -- icons::lucide', spec)
        source=json.loads((ROOT/'packaging/greyward-files/source.json').read_text())
        self.assertEqual(set(source['sourcePatches']), {
            'strata-native-icons.patch',
            'strata-preview-mode.patch',
            'strata-scan-properties.patch',
            'strata-window-controls.patch',
            'strata-protected-folders.patch',
            'strata-workspace.patch',
            'strata-folder-art.patch',
            'strata-frost.patch',
        })
        for name,digest in source['sourcePatches'].items():
            patch=(ROOT/'packaging/greyward-files'/name).read_bytes().replace(b'\r\n',b'\n')
            self.assertEqual(hashlib.sha256(patch).hexdigest(),digest,name)
        for name,digest in source['inputs']['desktop']['patches'].items():
            data=(ROOT/'packaging/greyward-files'/name).read_bytes().replace(b'\r\n',b'\n')
            self.assertEqual(hashlib.sha256(data).hexdigest(),digest,name)
        for name,digest in source['inputs']['desktop']['integrationInputs'].items():
            data=(ROOT/name).read_bytes().replace(b'\r\n',b'\n')
            self.assertEqual(hashlib.sha256(data).hexdigest(),digest,name)
        self.assertEqual(len(source['inputs']['vendor']['sha256']),64)
        self.assertIn('/usr/share/icons/Greyward',spec)
        self.assertIn('icons-build/LICENSES',spec)

    def test_external_or_active_icon_inputs_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'input.svg'
            for content in ('<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>',
                            '<svg xmlns="http://www.w3.org/2000/svg"><image href="https://example.invalid/image"/></svg>',
                            '<!DOCTYPE svg><svg xmlns="http://www.w3.org/2000/svg"/>'):
                path.write_text(content)
                with self.assertRaises(ValueError):
                    icons.svg_body(path)

    def test_native_desktop_theme_selection_is_scoped_and_uses_supported_setting(self):
        settings=(ROOT/'environment/session/desktop/settings.conf').read_text().splitlines()
        self.assertIn('FallbackIconThemeName=Greyward',settings)
        self.assertFalse(any(line.startswith('IconThemeName=') for line in settings))
        style=(ROOT/'environment/session/desktop/style/obsidian.cpp').read_text()
        self.assertIn('QIcon::setThemeName(QStringLiteral("Greyward"))',style)
        launcher=(ROOT/'environment/session/greyward-desktop-icons').read_text()
        self.assertIn('QT_STYLE_OVERRIDE=GreywardDesktop',launcher)


if __name__=='__main__':
    unittest.main()
