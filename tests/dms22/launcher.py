"""Check the rendered GREYWARD mark in the fixed 1x headless bar fixture."""
from pathlib import Path
import sys


# 3x3 luminance cells, sampled from the reviewed two-output DMS bar.
# Include negative space. A blank bar, bright rectangle or generic icon
# must not satisfy the display-recovery gate.
MARK = (
    "..............",
    ".....####.....",
    "...######.....",
    "..#####..###..",
    ".####...#####.",
    "####..#######.",
    "###..########.",
    "###.#####..##.",
    "###.###....##.",
    "###.###...###.",
    "###..##..####.",
    ".##....#####..",
    "........###...",
    "..............",
)


def launcher_visible(ppm):
    try:
        magic, size, maximum, data = ppm.split(b"\n", 3)
        w, h = map(int, size.split())
    except ValueError:
        return False
    if magic != b"P6" or maximum != b"255" or w < 70 or h < 62 or len(data) != 3*w*h:
        return False
    # Tolerate a one-pixel origin change, not loss of the central cutouts.
    stride = 3*w
    for dy in (0, -1, 1):
        for dx in (0, -1, 1):
            errors = 0
            for y, row in enumerate(MARK):
                start = (h-59+dy+3*y)*stride + 3*(26+dx)
                for x, cell in enumerate(row):
                    i = start + 9*x
                    light = sum(sum(data[k:k+9]) for k in (i, i+stride, i+2*stride))
                    errors += (light > 27*106) != (cell == "#")
                if errors > 12:
                    break
            else:
                return True
    return False


if __name__ == "__main__":
    sys.exit(0 if launcher_visible(Path(sys.argv[1]).read_bytes()) else 1)
