# Pwn Report artwork and reading sample

The document with the folded corner belongs to Pwn Report. The orange check represents a file digest, never approval of a draft. The site uses the Steel and Beacon Orange colors, type and controls from [RFS](https://real-fruit-snacks.github.io/rfs-brand/).

`docs/rfs.css`, `docs/rfs-components.css` and `docs/rfs-motion.js` are byte for byte the ones in rfs-brand v3.3.2, `brand/tokens/`. The pwn-broker, pwn-shop and pwn-playbooks pages still carry an older kit, based on v2.4.0 and without `rfs-motion.js`, so their copies differ. Change the kit in rfs-brand and copy it here, never the other way round.

## Artwork

- `docs/icon.svg` is the 64-unit source drawing. From the checkout root, regenerate the icon family with `python ../rfs-brand/tools/make-app-icon.py --svg docs/icon.svg --out docs --favicon-pngs` using the RFS v3.1.2 tools.
- The two `docs/assets/cover-*.svg` files are the master drawings. Each contains outlined lettering and a separate illustration. They supply the README and the landscape at the top of the site. Motion finishes once and respects reduced motion. Their path data is kept in svgo's short form, rounded to two decimals; the page loads them, so do the same after a redraw and compare the two pictures.
- Use the 1200 × 560 cover PNGs where vector images are unavailable. The 1280 × 640 social crops leave room for link preview trimming. The dark crop is the GitHub preview.
- `docs/art/make-panel.py` makes the two compact 820 × 328 illustrations for previews up to 640 CSS pixels wide. It reads the SVG masters and needs only the standard library.

## Reading sample

The [Alpine example](https://real-fruit-snacks.github.io/pwn-report/example/report.html) uses two literal text files from `docs/art/make-example.py`. The generator creates a synthetic archive in a temporary directory, renders the report and checks it. The web copy adds a title prefix, icons, a description, a canonical URL and a no-index directive. The body, styles and policy come from the offline reader. Never substitute a real report.

Run these checks from the repository root. Omit `--check` to refresh a generated file after editing its source.

```sh
python docs/art/make-panel.py --check
python docs/art/make-example.py --check
python -m pytest -q -W error
```

## Site

Keep the guide links in the same order on the site and in the README. Broker, Term, Shop, Playbooks and Report share the `Pwn handbook` sections in `styles.css` and `script.js`. Keep the self-hosted variable fonts with their licenses. Check the folder, Markdown and build log views with scripts enabled and disabled. The reader must remain usable from disk without any website files.
