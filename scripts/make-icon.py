from PIL import Image, ImageDraw
import math, os

S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# soft rounded plate
d.rounded_rectangle([32, 32, S - 32, S - 32], radius=224, fill=(234, 241, 255, 255),
                    outline=(201, 216, 242, 255), width=10)
# inner highlight
d.rounded_rectangle([52, 52, S - 52, S - 52], radius=206, outline=(255, 255, 255, 210), width=6)

cx, top, half, bottom = 512, 246, 286, 806

def shield_points(cx, top, half, bottom, n=80):
    pts = []
    # top edge with rounded corners
    r = 74
    pts.append((cx - half + r, top))
    pts.append((cx + half - r, top))
    # right rounded corner
    for i in range(1, n // 4):
        a = -math.pi / 2 + (math.pi / 2) * i / (n // 4)
        pts.append((cx + half - r + r * math.cos(a), top + r + r * math.sin(a)))
    # right side to the bottom point (quadratic curve)
    for i in range(1, n):
        t = i / n
        x = cx + half
        y = top + r + (bottom - top - r) * t
        # pull inward near the bottom
        x = x - (half - 60) * (t ** 2.1)
        pts.append((x, y))
    pts.append((cx, bottom))
    # left side upward
    for i in range(n - 1, 0, -1):
        t = i / n
        x = cx - half
        y = top + r + (bottom - top - r) * t
        x = x + (half - 60) * (t ** 2.1)
        pts.append((x, y))
    for i in range(n // 4 - 1, 0, -1):
        a = -math.pi / 2 + (math.pi / 2) * i / (n // 4)
        pts.append((cx - half + r - r * math.cos(a), top + r + r * math.sin(a)))
    return pts

pts = shield_points(cx, top, half, bottom)
d.polygon(pts, fill=(255, 255, 255, 255), outline=(66, 99, 139, 255))
# redraw outline thicker
d.line(pts + [pts[0]], fill=(66, 99, 139, 255), width=22, joint="curve")

# check mark
check = [(366, 520), (470, 628), (672, 398)]
d.line(check, fill=(63, 163, 107, 255), width=64, joint="curve")
for p in check:
    d.ellipse([p[0] - 32, p[1] - 32, p[0] + 32, p[1] + 32], fill=(63, 163, 107, 255))

# small sparkle
def sparkle(cx, cy, r, color):
    d.polygon([(cx, cy - r), (cx + r * .26, cy - r * .26), (cx + r, cy),
               (cx + r * .26, cy + r * .26), (cx, cy + r),
               (cx - r * .26, cy + r * .26), (cx - r, cy),
               (cx - r * .26, cy - r * .26)], fill=color)

sparkle(792, 286, 54, (54, 118, 232, 255))
sparkle(224, 748, 30, (129, 170, 255, 255))

os.makedirs("assets", exist_ok=True)
master = img.resize((256, 256), Image.LANCZOS)
master.save("assets/thodcleaner-256.png")
sizes = [16, 24, 32, 48, 64, 128, 256]
frames = []
for s in sizes:
    frames.append(img.resize((s, s), Image.LANCZOS))
frames[-1].save("assets/thodcleaner.ico", format="ICO",
                sizes=[(s, s) for s in sizes], append_images=frames[:-1])
print("icon written")
