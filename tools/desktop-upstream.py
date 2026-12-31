#!/usr/bin/python3
"""Read public tag metadata, compare with the five desktop package pins. No installers."""
import json
from pathlib import Path
import re
import sys
import urllib.request

PACKAGES = Path(__file__).resolve().parents[1] / "packaging"
SEMVER = re.compile(r"v?([0-9]+\.[0-9]+\.[0-9]+)")


def pins():
    spec = (PACKAGES / "greyward-enrollment/greyward-enrollment.spec").read_text()
    uwsm = (PACKAGES / "greyward-uwsm/uwsm.spec").read_text()
    files = json.loads((PACKAGES / "greyward-files/source.json").read_text())
    return {
        "labwc/labwc": re.search(r"^Source1: labwc-([0-9.]+)-source", spec, re.M)[1],
        "Vladimir-csp/uwsm": re.search(r"^Version: (\S+)", uwsm, re.M)[1],
        "cilium/tetragon": json.loads((PACKAGES / "greyward-intelligence/source.json").read_text())["version"],
        "lxqt/pcmanfm-qt": files["inputs"]["desktop"]["root"].removeprefix("pcmanfm-qt-"),
        "jtheoof/swappy": json.loads((PACKAGES / "greyward-swappy/source.json").read_text())["version"],
    }


def newest(tags):
    if not isinstance(tags, list):
        raise ValueError("Invalid metadata")
    versions = [m[1] for tag in tags if isinstance(tag, dict)
                and (m := SEMVER.fullmatch(str(tag.get("name", ""))))]
    return max(versions, key=lambda version: tuple(map(int, version.split("."))))


def audit():
    result = 0
    for repo, version in pins().items():
        try:
            request = urllib.request.Request(f"https://api.github.com/repos/{repo}/tags?per_page=100",
                                             headers={"Accept": "application/vnd.github+json"})
            with urllib.request.urlopen(request, timeout=15) as response:
                tag = newest(json.loads(response.read(524288)))
            status = "matched" if version == tag else "review"
            print(f"{repo}  pinned {version}  upstream tag {tag}  {status}")
            if status == "review":
                result = max(1, result)
        except (OSError, ValueError) as error:
            print(f"{repo}  unavailable ({error})", file=sys.stderr)
            result = 2
    return result


if __name__ == "__main__":
    sys.exit(audit())
