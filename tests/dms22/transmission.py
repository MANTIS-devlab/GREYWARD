"""Check actual scene transmission on the 2560×1440 Graphite test desktop.

In a private graphical session, place an opaque RGB test window behind a
widget-free stretch of the bottom bar. Supply its screenshot and the same
scene with the center drawer open. No access to desktop APIs is needed.
"""
import argparse
from statistics import median

from PIL import Image, ImageStat


def sample(image, x, y):
    return ImageStat.Stat(image.crop((x - 3, y - 3, x + 4, y + 4))).median[:3]


def transmission(image, points):
    # Compare each primary with the same channel on the two other stripes.
    # This cancels the graphite tint, including its vertical gradient.
    levels = []
    for channel, point in enumerate(points):
        differences = []
        for y in range(image.height - 54, image.height - 14, 4):
            value = sample(image, point, y)[channel]
            other = [sample(image, x, y)[channel] for x in points if x != point]
            differences.append(value - sum(other) / 2)
        levels.append(median(differences) / 255)
    return levels


def check(plain, joined, points):
    if plain.size != (2560, 1440) or joined.size != plain.size:
        raise ValueError("Expected matched 1x desktop captures at 2560×1440")
    for channel, x in enumerate(points):
        source = sample(plain, x, plain.height - 100)
        if source[channel] < 250 or sum(source) - source[channel] > 10:
            raise ValueError(f"Missing primary stripe at x={x}")
    # The open clock covers the blue strip above the bar. Its text area
    # must stay neutral, even as the bar transmits the colour below it.
    covered = sample(joined, points[2], joined.height - 100)
    if max(covered) - min(covered) > 24 or max(covered) > 105:
        raise ValueError("Clock drawer missing or its backing lost")
    bare = transmission(plain, points)
    attached = transmission(joined, points)
    for a, b in zip(bare, attached):
        if not (0.39 <= a <= 0.51 and 0.39 <= b <= 0.51 and abs(a - b) <= 0.025):
            raise ValueError(f"Unexpected bar transmission {a:.3f} / {b:.3f}")
    return bare, attached


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plain")
    parser.add_argument("joined")
    parser.add_argument("--rgb", type=int, nargs=3, default=(784, 860, 960),
                        help="Horizontal coordinates of uncovered red, green and blue stripes")
    args = parser.parse_args()
    with Image.open(args.plain) as plain, Image.open(args.joined) as joined:
        for ratios in check(plain.convert("RGB"), joined.convert("RGB"), args.rgb):
            print(" ".join(f"{r:.1%}" for r in ratios))
