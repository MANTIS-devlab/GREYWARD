"""Verify the lazy settings window really renders in the two-output fixture."""
import subprocess
import time


def capture():
    frames = []
    for output in ("HEADLESS-1", "HEADLESS-2"):
        ppm = subprocess.check_output(["grim", "-s", "1", "-o", output, "-t", "ppm", "-"], timeout=4)
        magic, size, maximum, pixels = ppm.split(b"\n", 3)
        w, h = map(int, size.split())
        if magic != b"P6" or maximum != b"255" or len(pixels) != w*h*3:
            raise RuntimeError("Invalid headless capture")
        # Sample only the interior. Clock and taskbar changes cannot open a window.
        frames.append([pixels[y*w*3+x*3:y*w*3+x*3+3]
                       for y in range(h//6, h*5//6, 12)
                       for x in range(w//5, w*4//5, 12)])
    return frames


def changed(a, b):
    return max(sum(max(abs(x-y) for x, y in zip(left, right)) >= 8
                   for left, right in zip(old, new, strict=True)) / len(old)
               for old, new in zip(a, b, strict=True))


def show(args, previous, minimum):
    subprocess.run(["dms", "ipc", "call", "settings", *args], timeout=6, check=True)
    for _ in range(16):
        time.sleep(0.30)
        current = capture()
        if changed(previous, current) >= minimum:
            time.sleep(0.45)
            stable = capture()
            if changed(previous, stable) >= minimum:
                return stable
    raise RuntimeError(f"No rendered settings transition for {args}")


desktop = capture()
appearance = show(["openWith", "personalization"], desktop, 0.18)
notifications = show(["openWith", "notifications"], appearance, 0.08)
restored = show(["close"], notifications, 0.18)
if changed(desktop, restored) > 0.05:
    raise RuntimeError("Settings did not return to the original desktop")
print("Settings rendered, changed page and closed")
