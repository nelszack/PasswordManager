The desktop and browser extension share `password-manager.svg` as their icon
source. The desktop shortcut embeds the SVG; its window embeds 64 × 64 RGBA
pixels to avoid adding an image decoder dependency. The extension uses PNGs.
Windows shortcuts can use `password-manager.ico`, which contains sizes from
16 × 16 through 256 × 256 pixels. Its 128 and 256 px images are stored as PNG
(read by Windows Vista and later), which keeps the icon at 43 KB instead of
373 KB of uncompressed bitmaps.

Android currently uses its own vector icon at
`android/app/src/main/res/drawable/ic_key.xml`; the regeneration commands below
do not update that icon. Native mobile colors/themes and the navigation chevron
are Android resources, documented in [Android development](../docs/development.md#android-development).

After editing the SVG, regenerate the derived assets from the repository root
with `rsvg-convert` (librsvg) and `magick` (ImageMagick):

```bash
for size in 16 32 48 128; do
  rsvg-convert -w "$size" -h "$size" assets/password-manager.svg \
    -o "extension/icons/icon${size}.png"
done
rsvg-convert -w 64 -h 64 assets/password-manager.svg | \
  magick png:- -depth 8 rgba:assets/password-manager-64.rgba
rsvg-convert -w 256 -h 256 assets/password-manager.svg | \
  magick png:- -define icon:auto-resize=256,128,64,48,32,24,16 assets/password-manager.ico
python3 scripts/png_ico_entries.py assets/password-manager.ico
```
