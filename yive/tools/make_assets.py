"""Build the logo, icons and fonts from Red Hat Display. Run from anywhere."""
import io, os
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.transformPen import TransformPen
from PIL import Image, ImageDraw, ImageFont

here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets")
site = os.path.join(here, "..", "..", "site", "assets")
os.makedirs(site, exist_ok=True)
src = os.path.join(here, "fonts", "RedHatDisplay-VF.ttf")

def instance(w):
    f = instantiateVariableFont(TTFont(src), {"wght": w})
    p = os.path.join(here, "fonts", f"RedHatDisplay-{w}.ttf")
    f.save(p)
    return p, TTFont(p)

for w in (500, 700):
    instance(w)
black_path, black = instance(900)
f = TTFont(src); f.flavor = "woff2"; f.save(os.path.join(site, "RedHatDisplay.woff2"))

gs, cmap = black.getGlyphSet(), black.getBestCmap()
def bounds(ch):
    b = BoundsPen(gs); gs[cmap[ord(ch)]].draw(b); return b.bounds

# Coin: white disc, black ring, black capital Y centred on its own bounds.
x0, y0, x1, y1 = bounds("Y")
s = 222 / (y1 - y0)
pen = SVGPathPen(gs, ntos=lambda v: f"{v:.1f}".rstrip("0").rstrip("."))
gs[cmap[ord("Y")]].draw(TransformPen(pen, (s, 0, 0, -s, 256 - s * (x0 + x1) / 2, 256 + s * (y0 + y1) / 2)))
coin = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-label="yive coin">'
        '<circle cx="256" cy="256" r="256" fill="#fff"/>'
        '<circle cx="256" cy="256" r="219" fill="none" stroke="#000" stroke-width="22"/>'
        f'<path d="{pen.getCommands()}"/></svg>')

# Icon for small sizes: one thick black edge and a larger Y, which stay clear at 16 pixels.
SMALL_R, SMALL_Y = 0.425, 0.5
s = SMALL_Y * 512 / (y1 - y0)
pen = SVGPathPen(gs, ntos=lambda v: f"{v:.1f}".rstrip("0").rstrip("."))
gs[cmap[ord("Y")]].draw(TransformPen(pen, (s, 0, 0, -s, 256 - s * (x0 + x1) / 2, 256 + s * (y0 + y1) / 2)))
icon = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><circle cx="256" cy="256" r="256"/>'
        f'<circle cx="256" cy="256" r="{SMALL_R * 512:.0f}" fill="#fff"/><path d="{pen.getCommands()}"/></svg>')
open(os.path.join(site, "icon.svg"), "w").write(icon)

# Wordmark: "yive" as outlines.
pen, x = SVGPathPen(gs, ntos=lambda v: f"{v:.0f}"), 0
for ch in "yive":
    g = gs[cmap[ord(ch)]]
    g.draw(TransformPen(pen, (1, 0, 0, -1, x, 0))); x += g.width - 14
top = max(bounds(c)[3] for c in "yive"); bot = min(bounds(c)[1] for c in "yive")
word = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 {-top:.0f} {x:.0f} {top - bot:.0f}" role="img" aria-label="yive">'
        f'<path fill="#fff" d="{pen.getCommands()}"/></svg>')
for d in (here, site):
    open(os.path.join(d, "coin.svg"), "w").write(coin)
    open(os.path.join(d, "yive.svg"), "w").write(word)

def raster(px, small=False):
    small = small or px <= 48
    k = 8 if px <= 64 else 4
    n = px * k
    im = Image.new("RGBA", (n, n), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    ring = lambda r, **kw: d.ellipse((n * (.5 - r), n * (.5 - r), n * (.5 + r) - 1, n * (.5 + r) - 1), **kw)
    if small:
        ring(.5, fill="black"); ring(SMALL_R, fill="white")
    else:
        ring(.5, fill="white"); ring(.449, outline="black", width=round(n * .043))
    h = (SMALL_Y if small else 0.434) * n
    font = ImageFont.truetype(black_path, round(h * black["head"].unitsPerEm / (y1 - y0)))
    b = d.textbbox((0, 0), "Y", font=font)
    d.text((n / 2 - (b[0] + b[2]) / 2, n / 2 - (b[1] + b[3]) / 2), "Y", font=font, fill="black")
    return im.resize((px, px), Image.LANCZOS)

sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
imgs = [raster(s) for s in sizes]
for p in (os.path.join(here, "yive.ico"), os.path.join(site, "..", "favicon.ico")):
    imgs[-1].save(p, sizes=[(s, s) for s in sizes], append_images=imgs[:-1])
raster(256).save(os.path.join(here, "coin-256.png"))
raster(64, small=True).save(os.path.join(here, "icon-64.png"))
raster(180).save(os.path.join(site, "apple-touch-icon.png"))

# Social preview card.
card = Image.new("RGB", (1200, 630), "black")
c = raster(300); card.paste(c, (110, 165), c)
d = ImageDraw.Draw(card)
d.text((470, 130), "yive", font=ImageFont.truetype(black_path, 240), fill="white")
d.text((482, 420), "Peer-to-peer electronic cash", font=ImageFont.truetype(os.path.join(here, "fonts", "RedHatDisplay-500.ttf"), 46), fill="white")
card.save(os.path.join(site, "card.png"))

sheet = Image.new("RGB", (900, 320), "black")
ImageDraw.Draw(sheet).rectangle((450, 0, 900, 320), fill="white")
for ox in (0, 450):
    sheet.paste(imgs[-1], (20 + ox, 30), imgs[-1])
    y = 30
    for i in imgs[:7]:
        sheet.paste(i, (310 + ox, y), i); y += i.height + 4
sheet.save(os.path.join(os.environ.get("SHEET_DIR", here), "sheet.png"))
