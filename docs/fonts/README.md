# Fonts

The fonts the document is set in, so every build (local or CI) produces the same PDF:
`typst compile --font-path docs/fonts --ignore-system-fonts …` (`just doc`; `just doc-print` runs
`scripts/doc-print.sh`, which passes the same flags).

| Family | Files | Licence |
|---|---|---|
| TGL 0-1451 Engschrift | `TGL_0-1451Eng.ttf` | No licence text in the file and none confirmed online (DaFont lists it as "100% Free"); Javier decided on 2026-12-11 to use it (ISSS v2) |
| IBM Plex Sans | `IBMPlexSans-*.ttf` | SIL Open Font License 1.1 (Reserved Font Name "Plex"), `IBM-Plex-LICENSE.txt` |
| JetBrains Mono 2.304 | `JetBrainsMono-*.ttf` (Regular, Medium, SemiBold, Bold and their italics) | SIL Open Font License 1.1, `JetBrainsMono-OFL.txt` |
| DejaVu Math TeX Gyre | `DejaVuMathTeXGyre.ttf` | Bitstream Vera licence (DejaVu changes public domain), `DejaVuMathTeXGyre-LICENSE.txt` |

The licence texts come from the families' upstream distributions (google/fonts for the OFL
fonts, IBM's Plex distribution for Plex Sans, Debian's fonts-dejavu-extra for DejaVu); JetBrains Mono's is the standard OFL 1.1 text
under the copyright line in the fonts' name table. The fonts are unmodified.
