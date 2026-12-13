#!/usr/bin/env python3
"""Generate docs/demo.gif: a fake terminal drawn with Pillow from REAL ISODOR
output recorded in docs/demo_run.ansi (no screen capture, no metadata in the
GIF). Target is a disposable local test server with fictitious content
(docs/demo_server.py) — never a real external host.

Verdict lines ("-> SUSPECT"/"-> OK") carry no ANSI color in the real output
(a plain print()); they are tinted here by keyword match only, using the
report's own semantics (SUSPECT = needs attention, OK = properly denied) -
the text itself is untouched, real output.

Re-record the output:
    cd docs
    rm -f report.md authorized_runs.log
    python3 demo_server.py &
    sleep 1
    script -qec "stty cols 100; python3 ../isodor.py --target http://127.0.0.1:8094/ \\
        --i-am-authorized --paths --path-wordlist path-wordlist.txt \\
        --diff --endpoints endpoints.txt --auth-cookie 'session=demo-admin' --rps 10" \\
        /dev/null | tr -d '\\r' > demo_run.ansi
    kill %1
    rm -f report.md authorized_runs.log

Usage: python3 docs/make_demo.py   (needs Pillow)
"""
import re
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 13)
CW, CH = 8, 17
COLS, ROWS = 100, 20
W, H = COLS * CW + 20, ROWS * CH + 44
BG, FG, BAR = (10, 13, 18), (205, 212, 222), (18, 23, 32)
LIGHT = (150, 190, 255)
ANSI = re.compile(r"\x1b\[([0-9;]*)m")

SUSPECT_COLOR = (255, 120, 90)
OK_COLOR = (90, 210, 150)


def xterm256(n):
    """xterm 256-color index -> RGB."""
    if n < 16:
        base = [(0, 0, 0), (205, 49, 49), (13, 188, 121), (229, 229, 16), (36, 114, 200),
                (188, 63, 188), (17, 168, 205), (229, 229, 229)]
        return base[n % 8]
    if n >= 232:
        v = 8 + (n - 232) * 10
        return (v, v, v)
    n -= 16
    lv = [0, 95, 135, 175, 215, 255]
    return (lv[n // 36], lv[(n // 6) % 6], lv[n % 6])


def parse(text):
    """ANSI text -> list of lines, each a list of (char, color)."""
    lines, cur, col, pos = [], [], FG, 0

    def put(chunk):
        nonlocal cur
        for ch in chunk:
            if ch == "\n":
                lines.append(cur)
                cur = []
            else:
                cur.append((ch, col))

    for m in ANSI.finditer(text):
        put(text[pos:m.start()])
        pos = m.end()
        p = m.group(1)
        if p in ("0", ""):
            col = FG
        elif p.startswith("38;5;"):
            col = xterm256(int(p.split(";")[2]))
    put(text[pos:])
    if cur:
        lines.append(cur)

    # Tint plain verdict lines by keyword (real text, no ANSI in the source).
    tinted = []
    for ln in lines:
        text_only = "".join(c for c, _ in ln)
        if text_only.endswith("SUSPECT") or text_only.endswith("OPEN") or text_only.endswith("REVIEW"):
            ln = [(c, SUSPECT_COLOR) for c, _ in ln]
        elif text_only.endswith("-> OK"):
            ln = [(c, OK_COLOR) for c, _ in ln]
        tinted.append(ln)
    return tinted


def render(lines, cursor=True):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 24], fill=BAR)
    for i, c in enumerate([(200, 70, 60), (210, 180, 60), (80, 160, 220)]):
        d.ellipse([10 + i * 18, 7, 20 + i * 18, 17], fill=c)
    d.text((W // 2 - 55, 5), "ISODOR - demo", font=FONT, fill=(170, 190, 215))
    lines = lines[-ROWS:]
    for y, line in enumerate(lines):
        for x, (ch, col) in enumerate(line[:COLS]):
            d.text((10 + x * CW, 32 + y * CH), ch, font=FONT, fill=col)
    if cursor and lines:
        x0 = 10 + min(len(lines[-1]), COLS) * CW
        y0 = 32 + (len(lines) - 1) * CH
        d.rectangle([x0, y0, x0 + CW - 2, y0 + CH - 3], fill=(80, 160, 220))
    return im


frames, durs = [], []


def add(lines, ms, cursor=True):
    frames.append(render(lines, cursor))
    durs.append(ms)


def typed(lines, text, ms=35):
    for i in range(1, len(text) + 1):
        add(lines[:-1] + [lines[-1] + [(c, LIGHT) for c in text[:i]]], ms)
    lines[-1] = lines[-1] + [(c, LIGHT) for c in text]


screen = [[(c, (120, 135, 160)) for c in "$ "]]
add(screen, 500)
typed(screen, "isodor.py --target http://127.0.0.1:8094/ --i-am-authorized \\")
add(screen, 300, False)
screen.append([(c, (120, 135, 160)) for c in "    --paths --path-wordlist path-wordlist.txt \\"])
add(screen, 300, False)
screen.append([(c, (120, 135, 160)) for c in "    --diff --endpoints endpoints.txt --auth-cookie 'session=***'"])
add(screen, 500, False)

out = parse((HERE / "demo_run.ansi").read_text())
for i, ln in enumerate(out):
    screen.append(ln)
    add(screen, 90 if i < 5 else 420, False)

screen += [[], [(c, (120, 135, 160)) for c in "# own disposable local test server (127.0.0.1) - fictitious content only"]]
add(screen, 3400, False)

frames[0].save(HERE / "demo.gif", save_all=True, append_images=frames[1:], duration=durs,
               loop=0, optimize=True)
print(f"{len(frames)} frames -> docs/demo.gif")
