#!/usr/bin/env python3
"""生成墨探图标：蓝渐变底 + 脉冲波形 + 状态点 + 红印「探」。"""
import os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
FONT_CANDIDATES = [
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Bold.ttc",
]

def font(size):
    for p in FONT_CANDIDATES:
        if os.path.exists(p):
            try:
                return ImageFont.truetype(p, size, index=2)
            except Exception:
                return ImageFont.truetype(p, size)
    return ImageFont.load_default()

def draw(size):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size / 256
    # 蓝渐变近似：分层圆角矩形
    for i in range(24):
        t = i / 23
        col = (int(47 - 21 * t), int(123 - 28 * t), int(255 - 31 * t), 255)
        inset = 4 * s + i * 0.4 * s
        d.rounded_rectangle([inset, inset, 252 * s - i * 0.2 * s, 252 * s], radius=48 * s, fill=col)
    # 脉冲波形
    pts = [(36, 128), (82, 128), (104, 78), (132, 172), (152, 108), (168, 128), (214, 128)]
    d.line([(x * s, y * s) for x, y in pts], fill=(255, 255, 255, 255), width=max(2, int(13 * s)), joint="curve")
    # 状态点
    r = 17 * s
    d.ellipse([196 * s - r, 62 * s - r, 196 * s + r, 62 * s + r], fill=(58, 157, 116, 255), outline=(255, 255, 255, 255), width=max(1, int(5 * s)))
    # 红印
    d.rounded_rectangle([186 * s, 186 * s, 240 * s, 240 * s], radius=10 * s, fill=(200, 64, 42, 255))
    d.text((213 * s, 213 * s), "探", font=font(int(36 * s)), fill=(255, 255, 255, 255), anchor="mm")
    return img

for name, size in [("ICON.PNG", 64), ("ICON_256.PNG", 256)]:
    draw(size).save(os.path.join(ROOT, name))
os.makedirs(os.path.join(ROOT, "app/ui/images"), exist_ok=True)
draw(256).save(os.path.join(ROOT, "app/ui/images/icon_256.png"))
draw(64).save(os.path.join(ROOT, "app/ui/images/icon_64.png"))
print("icons done")
