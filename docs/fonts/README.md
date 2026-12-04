# Fonts

The fonts the document is set in, so every build (local or CI) produces the same PDF:
`typst compile --font-path docs/fonts --ignore-system-fonts …` (`just doc`; `just doc-print` runs
`scripts/doc-print.sh`, which passes the same flags).

| Family | Files | Licence |
|---|---|---|
| Barlow Condensed | `BarlowCondensed-*.ttf` | SIL Open Font License 1.1, `BarlowCondensed-OFL.txt` |
| Space Grotesk | `SpaceGrotesk-*.ttf` | SIL Open Font License 1.1, `SpaceGrotesk-OFL.txt` |
| JetBrains Mono 2.304 | `JetBrainsMono-*.ttf` (Regular, Medium, SemiBold, Bold and their italics) | SIL Open Font License 1.1, `JetBrainsMono-OFL.txt` |
| DejaVu Math TeX Gyre | `DejaVuMathTeXGyre.ttf` | Bitstream Vera licence (DejaVu changes public domain), `DejaVuMathTeXGyre-LICENSE.txt` |

The licence texts come from the families' upstream distributions (google/fonts for the OFL
fonts, Debian's fonts-dejavu-extra for DejaVu); JetBrains Mono's is the standard OFL 1.1 text
under the copyright line in the fonts' name table. The fonts are unmodified.
