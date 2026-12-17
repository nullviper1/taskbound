"""Record the allowlisted demo stream, then render those same terminal events."""

import json
import re
import sys
import time
from pathlib import Path

import imageio_ffmpeg as ff
from PIL import Image, ImageDraw, ImageFont

from scripts.demo import run_local, save

SIZE = (1440, 896)
FPS = 8


def font(size, bold=False):
    for name in (
        ["consolab.ttf", "DejaVuSansMono-Bold.ttf"]
        if bold
        else ["consola.ttf", "DejaVuSansMono.ttf"]
    ):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    raise RuntimeError("Install DejaVu Sans Mono for the optional video render")


def screen(lines):
    bg = "#101922"
    sheet = Image.new("RGB", SIZE, bg)
    pen = ImageDraw.Draw(sheet)
    mint = "#80e4c3"
    pale = "#f6fafb"
    muted = "#9cb1c2"
    pen.rounded_rectangle((58, 50, 111, 103), radius=13, fill=mint)
    pen.text((69, 56), "T", font=font(40, True), fill=bg)
    pen.text((134, 46), "Taskbound", font=font(48, True), fill=pale)
    pen.text((136, 110), "AGENT IDENTITY   /   RUNTIME AUTHORIZATION", font=font(19), fill=muted)
    pen.text((1380, 65), "SYNTHETIC   /   LOOPBACK", anchor="ra", font=font(21, True), fill=mint)
    pen.text((1380, 108), "Ed25519   ·   300s grants", anchor="ra", font=font(19), fill=muted)
    pen.rounded_rectangle((58, 168, 1382, 788), radius=22, fill="#172633")
    pen.text((90, 192), "$ python -m scripts.demo", font=font(25), fill=muted)
    pen.line((86, 244, 1354, 244), fill="#344552", width=2)
    if not lines:
        pen.text((90, 280), "Starting the issuer and resource service...", font=font(24), fill=pale)
    for i, text in enumerate(lines):
        step, action, detail = text.strip().split(maxsplit=2)
        y = 273 + 50 * i
        color = {"DENY": "#ffb77b", "REVOKE": "#d3b0f6"}.get(action, mint)
        pen.text((90, y), step, font=font(23), fill=muted)
        pen.text((163, y), action, font=font(23, True), fill=color)
        if pen.textlength(detail, font=font(23)) > 988:
            raise ValueError("demo line too wide")
        pen.text((348, y), detail, font=font(23), fill=pale)
    pen.text((60, 824), f"Checks   {len(lines):02} / 10", font=font(22), fill=pale)
    for i in range(10):
        x = 350 + 104 * i
        pen.rounded_rectangle(
            (x, 832, x + 95, 840), radius=4, fill=mint if i < len(lines) else "#344552"
        )
    return sheet


def record(out):
    out.mkdir(parents=True, exist_ok=False)
    events = []
    start = time.monotonic()
    header = {"version": 2, "width": 96, "height": 16, "title": "Taskbound local verification"}

    def emit(line):
        if not re.fullmatch(r"[0-9]{2}  [A-Z]+ +[a-zA-Z0-9, ./$-]+", line) or re.search(
            r"[a-zA-Z0-9_-]{24,}", line
        ):
            raise ValueError("unexpected demo output")
        events.append([round(time.monotonic() - start, 3), "o", line + "\r\n"])
        print(line, flush=True)
        time.sleep(1.65)

    trace = run_local(emit=emit)
    if len(events) != 10:
        raise ValueError("incomplete walkthrough")
    save(out / "evidence", trace)
    (out / "taskbound.cast").write_text(
        "".join(json.dumps(x) + "\n" for x in [header, *events]), encoding="utf8", newline="\n"
    )
    return events


def render(events, out):
    stream = ff.write_frames(
        str(out / "taskbound.mp4"),
        SIZE,
        fps=FPS,
        codec="libx264",
        quality=8,
        output_params=["-movflags", "+faststart", "-threads", "2"],
    )
    stream.send(None)
    current = []
    last = 0
    try:
        for stamp, _, line in events + [[events[-1][0] + 3, "o", ""]]:
            page = screen(current)
            frame = page.tobytes()
            while last < round(stamp * FPS):
                stream.send(frame)
                last += 1
            if line:
                current.append(line)
        page.save(out / "review.png")
    finally:
        stream.close()
    movie = ff.read_frames(str(out / "taskbound.mp4"))
    meta = next(movie)
    if meta["size"] != SIZE or sum(1 for _ in movie) != last:
        raise ValueError("video integrity failure")
    print(f"Verified {last} decoded frames at {FPS} fps")


if __name__ == "__main__":
    target = Path(sys.argv[1])
    render(record(target), target)
