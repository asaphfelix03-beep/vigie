"""Dessine l'icône de Vigie : un document dont le chiffrement a été arrêté. Usage : python icones/dessiner.py"""
from pathlib import Path

from PIL import Image, ImageDraw

MER, NUIT, FEUILLE, LIGNE, SIGNAL = "#0B4A8F", "#062B56", "#F7FAFD", "#9DB7D3", "#FFD23F"
S = 1024
ici = Path(__file__).parent
im = Image.new("RGBA", (S, S))
d = ImageDraw.Draw(im)
d.rounded_rectangle((64, 64, 960, 960), 200, fill=MER)
x0, y0, x1, y1, pli = 272, 192, 752, 832, 144
d.polygon([(x0, y0), (x1 - pli, y0), (x1, y0 + pli), (x1, y1), (x0, y1)], fill=FEUILLE)
c = 80
motif = ["1011..", "0110..", "110101"]  # le haut est brouillé, le reste est intact
for r, rangee in enumerate(motif):
    for k, v in enumerate(rangee):
        if v != ".":
            d.rectangle((x0 + k * c, y0 + r * c, x0 + (k + 1) * c - 1, y0 + (r + 1) * c - 1), fill=SIGNAL if v == "1" else NUIT)
d.polygon([(x1 - pli, y0), (x1 - pli, y0 + pli), (x1, y0 + pli)], fill=LIGNE)
for k, largeur in enumerate((352, 352, 224)):
    y = y0 + 336 + k * 96
    d.rectangle((x0 + 64, y, x0 + 64 + largeur, y + 40), fill=LIGNE)
im.save(ici / "vigie.ico", sizes=[(n, n) for n in (16, 24, 32, 48, 64, 128, 256)])
im.save(ici / "vigie.icns")
im.resize((256, 256), Image.LANCZOS).save(ici.parent / "src" / "vigie" / "icone.png", optimize=True)
