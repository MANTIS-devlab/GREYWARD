"""Session language for fixed native labels. Never translate provider data."""
import os


def local(en, fr):
    for key in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        value = os.environ.get(key)
        if value:
            code = value.split(":", 1)[0].split(".", 1)[0].replace("-", "_")
            return fr if code.split("_", 1)[0].lower() == "fr" else en
    return en
