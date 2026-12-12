"""Stage the Fedora 45 Anaconda keyboard confirmation before storage setup."""
import argparse
import hashlib
from pathlib import Path
import subprocess

ANACONDA = Path("usr/lib64/python3.15/site-packages/pyanaconda/ui/gui")
SUMMARY = ANACONDA / "hubs/summary.py"
STORAGE = ANACONDA / "spokes/storage.py"
FILES = (SUMMARY.as_posix(), STORAGE.as_posix())
UPSTREAM = {
    SUMMARY: "538fac09d281fcc3b8cc234c8a9f5be2d8187d5e6173e8600614f8c529b931f8",
    STORAGE: "11d291f9cd2f77b3398b6ebdd47a1668ae8ff8e054541c55f6557546da39628b",
}

SUMMARY_GATE = '''
    def refresh(self):
        super().refresh()
        self._spokes["KeyboardSpoke"].exited.connect(self._keyboard_done)

    def _keyboard_done(self, keyboard):
        if keyboard.completed:
            keyboard_confirmed.set()

    def _update_spokes(self):
        active = super()._update_spokes()
        keyboard = self._spokes["KeyboardSpoke"]
        if (not keyboard_confirmed.is_set() and keyboard.ready
                and not self._inSpoke and self.main_window.current_action is self):
            self._on_spoke_clicked(keyboard.selector, None, keyboard)
        return active

'''


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"Unexpected Anaconda patch context: {old.strip()}")
    return source.replace(old, new)


def patch(path, upstream):
    if hashlib.sha256(upstream).hexdigest() != UPSTREAM[path]:
        raise ValueError(f"Anaconda source changed: {path}")
    source = upstream.decode()
    if path == SUMMARY:
        source = replace_once(
            source,
            "from pyanaconda.ui.gui.hubs import Hub\n",
            "from pyanaconda.ui.gui.hubs import Hub\n"
            "from pyanaconda.ui.gui.spokes.storage import keyboard_confirmed\n",
        )
        return replace_once(
            source, "    def _on_continue_clicked(", SUMMARY_GATE + "    def _on_continue_clicked("
        )
    source = replace_once(source, "import sys\n", "import sys\nfrom threading import Event\n")
    source = replace_once(
        source, '__all__ = ["StorageSpoke"]\n', '__all__ = ["StorageSpoke"]\n\nkeyboard_confirmed = Event()\n'
    )
    return replace_once(
        source,
        "            self._check_required_passphrase()\n",
        "            # The watcher must wait outside the GTK thread so the native\n"
        "            # Keyboard page can be shown and explicitly confirmed.\n"
        "            if is_passphrase_required(self._partitioning):\n"
        "                keyboard_confirmed.wait()\n"
        "            self._check_required_passphrase()\n",
    )


def stage(stage2, root):
    for name in (SUMMARY, STORAGE):
        upstream = subprocess.check_output(["unsquashfs", "-cat", str(stage2), str(name)])
        patched = patch(name, upstream)
        compile(patched, str(name), "exec")
        destination = root / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(patched)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage2", type=Path)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    stage(args.stage2, args.root)
    print(*FILES, sep='\n')
