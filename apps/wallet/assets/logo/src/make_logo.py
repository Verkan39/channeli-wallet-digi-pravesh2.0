"""Builds the Channel i Wallet logo SVGs (final concept E1 from Figma).

Run from apps/wallet/assets/logo:  python3 src/make_logo.py
then render PNGs with rsvg-convert (see render.sh). Geometry is in the
192-unit Figma frame; the visible mark spans x/y 24..168.
"""

PURPLE, LAVENDER, TILE = "#6438C8", "#C9BFF5", "#F3EFFC"
U, QX, QY = 6, 69, 35  # QR module size and origin on the card
MODULES = {0: [4], 1: [3, 5], 2: [4], 3: [0, 2, 3, 6, 8], 4: [1, 4, 5, 7],
           5: [0, 3, 6, 8], 6: [4, 6, 7], 7: [3, 5, 8], 8: [4, 6, 7]}


def mark(mono: bool = False) -> str:
    """The mark's shapes. mono: single-colour silhouette for themed icons."""
    fg, light = ("#000000", None) if mono else (PURPLE, LAVENDER)
    qr = []
    for r, c in [(0, 0), (0, 6), (6, 0)]:
        x, y = QX + c * U, QY + r * U
        qr.append(f'<rect x="{x+1.75}" y="{y+1.75}" width="14.5" height="14.5" rx="3.5" '
                  f'fill="none" stroke="{fg}" stroke-width="3.5"/>')
        qr.append(f'<rect x="{x+6}" y="{y+6}" width="6" height="6" rx="1.5" fill="{fg}"/>')
    for r, cs in MODULES.items():
        for c in cs:
            qr.append(f'<rect x="{QX+c*U+0.5}" y="{QY+r*U+0.5}" width="5" height="5" '
                      f'rx="1.4" fill="{fg}"/>')
    i_shapes = '<circle cx="133" cy="129" r="11"/><rect x="125" y="145" width="16" height="23"/>'
    if mono:
        # Wallet front with the "i" cut out (even-odd), and the card as an
        # outline so the QR still reads in a one-colour themed icon.
        front = ("M46 98H146A22 22 0 0 1 168 120V146A22 22 0 0 1 146 168H46"
                 "A22 22 0 0 1 24 146V120A22 22 0 0 1 46 98Z"
                 "M144 129A11 11 0 0 1 133 140A11 11 0 0 1 122 129A11 11 0 0 1 133 118A11 11 0 0 1 144 129Z"
                 "M125 145H141V168H125Z")
        # Card outline stops where the wallet front starts (y=98), as in the
        # colour logo where the front hides the card's lower part.
        card = "M51 98V40A13 13 0 0 1 64 27H128A13 13 0 0 1 141 40V98"
        return (f'<path d="{card}" fill="none" stroke="{fg}" stroke-width="6"/>'
                + "".join(qr) +
                f'<path d="{front}" fill="{fg}" fill-rule="evenodd"/>')
    return (f'<rect x="24" y="66" width="144" height="102" rx="24" fill="{fg}"/>'
            f'<rect x="48" y="24" width="96" height="108" rx="16" fill="{light}"/>'
            + "".join(qr) +
            f'<rect x="24" y="98" width="144" height="70" rx="22" fill="{fg}"/>'
            f'<g fill="{light}">{i_shapes}</g>')


def svg(size: int, content_px: float, body: str, bg: str = "") -> str:
    """Centres the 144-unit mark in a size×size canvas at content_px wide."""
    s = content_px / 144
    off = (size - content_px) / 2 - 24 * s
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" '
            f'viewBox="0 0 {size} {size}">{bg}'
            f'<g transform="translate({off:.3f} {off:.3f}) scale({s:.5f})">{body}</g></svg>')


out = {
    # Full mark on transparent (in-app use).
    "mark.svg": svg(192, 144, mark()),
    # Legacy launcher icon: mark on the rounded lavender tile.
    "app_icon.svg": svg(1024, 640, mark(),
                        f'<rect width="1024" height="1024" rx="236" fill="{TILE}"/>'),
    # Adaptive icon foreground: 108 dp canvas, content inside the 66 dp safe zone.
    "adaptive_foreground.svg": svg(1024, 1024 * 58 / 108, mark()),
    "monochrome.svg": svg(1024, 1024 * 58 / 108, mark(mono=True)),
    # Splash (pre-Android 12) and Android 12+ splash icon (content in the 2/3 circle).
    "splash.svg": svg(768, 480, mark()),
    "splash_android12.svg": svg(1152, 520, mark()),
}
for name, data in out.items():
    with open(f"src/{name}", "w") as f:
        f.write(data)
print("wrote", ", ".join(out))
