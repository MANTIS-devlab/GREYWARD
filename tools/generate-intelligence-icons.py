#!/usr/bin/python3
"""Generate the GREYWARD severity instrument family from its canonical SVG."""
from pathlib import Path
import argparse,math
# Original lining figures. Qt can synthesize bold text twice at tray sizes.
# The shared 24 x 40 drawing area keeps counters open without runtime fonts.
DIGITS = (
    "M0-20C-16-20-16 20 0 20S16-20 0-20Z",
    "M-9-13L2-20V20M-8 20H12",
    "M-11-12C-6-27 21-20 8-2L-12 20H12",
    "M-11-20H10L-3-3C17-7 16 21 0 20Q-8 20-12 14",
    "M7 20V-20L-13 8H13",
    "M10-20H-9L-11-2C15-14 19 20 0 20Q-7 20-11 15",
    "M9-20Q-12-19-12 7C-12 25 12 24 12 7C12-9-9-8-12 6",
    "M-12-20H12L-5 20",
    "M0 0C-15 0-14-20 0-20S15 0 0 0C-16 0-16 20 0 20S16 0 0 0Z",
    "M-9 20Q12 19 12-7C12-25-12-24-12-7C-12 9 9 8 12-6",
)


def figures(score):
    text = str(score)
    return '\n    '.join(
        f'<path transform="translate({(2*i+1-len(text))*20} 0)" d="{DIGITS[int(digit)]}"/>'
        for i, digit in enumerate(text)
    )


root=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser();parser.add_argument('--check',action='store_true');args=parser.parse_args()
template=(root/'branding/source/intelligence-gauge.svg.in').read_text(encoding='utf-8')
for directory in (root/'branding/generated/intelligence',root/'security-center/data/intelligence-icons'):
 if not args.check:directory.mkdir(parents=True,exist_ok=True)
 for score in range(101):
  color='#e48383' if score>=75 else '#e5a274' if score>=35 else '#90bfa6'
  svg=template.format(score=score,color=color,scale=.78 if score==100 else 1,digits=figures(score),dash=f'{score*2*math.pi*55/100:.3f}',circumference=f'{2*math.pi*55:.3f}')
  p=directory/f'greyward-intelligence-{score}.svg'
  if args.check:
   assert p.read_bytes()==svg.encode('utf-8'),p
  else:p.write_text(svg,encoding='utf-8',newline='\n')
