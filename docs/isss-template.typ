// (c) Javier Fernandez @ JotaSoft 2026
// ============================================================
// INDUSTRIAL STRENGTH SOFTWARE SERVICES — Typst print template
// Ported from colors_and_type.css (ISSSDesignSystem_f35b98)
// ISSS v2, "enamel blue" (2026-12-11; publisher templates/isss-v2): blue replaces amber,
// framed boxes with label tabs replace coloured left rules, code is light, section openers
// are data plates, and the type is TGL 0-1451 Engschrift + IBM Plex Sans + JetBrains Mono.
// The amber v1 edition is git tag `isss-v1`.
// ============================================================

// ─── EDITION ───────────────────────────────────────────────
// `ebook` (the default) is the A4 design. `print` is a Lulu paperback, 7 x 10 in with bleed,
// built with `--input edition=print --input print-pages=N` (`scripts/doc-print.sh` and
// print-check set both).
#let edition = sys.inputs.at("edition", default: "ebook")
#assert(edition in ("ebook", "print"), message: "edition must be ebook or print")
#let for-print = edition == "print"
// The value for the ebook, or for the print edition.
#let pv(ebook, print) = if for-print { print } else { ebook }

// ─── RAW COLOR PALETTE ─────────────────────────────────────
// Print: neutrals are black ink only (luma), and the paper is the white sheet.
#let c-black      = pv(rgb("#0E0E0E"), luma(0))
#let c-ink        = pv(rgb("#1A1A1A"), luma(0))
#let c-steel-900  = pv(rgb("#242424"), luma(36))
#let c-steel-800  = pv(rgb("#2E2E2E"), luma(46))
#let c-steel-700  = pv(rgb("#3A3A3A"), luma(58))
#let c-steel-600  = pv(rgb("#4A4A4A"), luma(74))
#let c-steel-500  = pv(rgb("#666666"), luma(102))
#let c-steel-400  = pv(rgb("#888888"), luma(136))
#let c-steel-300  = pv(rgb("#AAAAAA"), luma(170))
#let c-steel-200  = pv(rgb("#CCCCCC"), luma(185))
// Lulu's floor for Standard Color is a 20% tint, so the lightest print grey is luma(204);
// steel-200 sits at luma(185) so it never merges with steel-100 in print.
#let c-steel-100  = pv(rgb("#E5E5E5"), luma(204))
#let c-paper      = pv(rgb("#F0EBE1"), luma(255))
#let c-white      = pv(rgb("#FAFAF8"), luma(255))

// The enamel blue that replaces amber as the brand.
#let c-brand      = rgb("#2E5C8A")   // fills: the data-plate cell, frames, label tabs
#let c-brand-txt  = rgb("#1F3F5F")   // links and accent text on paper
#let c-brand-pale = rgb("#8FB0CC")   // accent on dark surfaces, table heads (~44% tint)
#let c-brand-200  = rgb("#ACC4D9")   // the middle step, so amber-300/200/100 stay three blues
// The lightest blue is about 21% ink on screen; print takes a step darker (Lulu's 20% floor).
#let c-brand-100  = pv(rgb("#C9D8E6"), rgb("#C4D4E4"))
#let c-yellow     = rgb("#F5B800")   // only the Warning tab and the bolt mark

// Figures and chapters still name the v1 amber and info-blue tokens; they point at the
// blues, so nothing outside the template changes: amber-400 (bars, active states) becomes
// the pale blue, amber-200 the middle step, amber-100 the lightest, and the info blue the text blue.
#let c-amber-600  = c-brand
#let c-amber-500  = c-brand
#let c-amber-400  = c-brand-pale
#let c-amber-300  = c-brand-pale
#let c-amber-200  = c-brand-200
#let c-amber-100  = c-brand-100

#let c-red        = rgb("#CC2200")
#let c-red-light  = rgb("#FF3311")
#let c-green      = rgb("#1A7A3C")
#let c-blue       = c-brand-txt

// ─── SEMANTIC (light / print surface) ──────────────────────
#let bg-base         = c-white
#let bg-raised       = c-paper
#let bg-sunken       = rgb("#E8E3D8")
#let fg-primary      = c-black
#let fg-secondary    = c-steel-600
#let fg-muted        = c-steel-400
#let brand-primary   = c-brand-pale   // v1's amber accent role: bars, accents on dark
#let brand-deep      = c-brand-txt
#let border-default  = c-steel-200
#let border-strong   = c-steel-400
// The accent colour for text on paper (the name is v1's).
#let amber-txt       = c-brand-txt

// ─── FONT STACKS ───────────────────────────────────────────
// TGL 0-1451 Engschrift (Peter Wiegel's DIN 1451 Engschrift) has a single weight: hierarchy
// comes from size. It covers Latin-1 and Latin Extended-A, but no arrows or math symbols,
// so keep those out of display text.
#let font-display = "TGL 0-1451 Engschrift"
#let font-body    = "IBM Plex Sans"
#let font-mono    = ("JetBrains Mono", "DejaVu Sans Mono")
// JetBrains Mono is taller than IBM Plex Mono, which the layout was set in. Every monospace
// text uses Plex Mono's cap height as its top edge, so code keeps the old line pitch.
#let mono-edge    = 0.698em
#let font-math    = "DejaVu Math TeX Gyre"

#let PAGE-MARGIN = 20mm

// ─── PRINT GEOMETRY ────────────────────────────────────────
// Lulu's 0.125 in bleed on every side of the 7 x 10 in trim, its 0.5 in safety margin, and
// its gutter for the page count on the spine side.
#let bleed = pv(0mm, 0.125in)
#let print-pages = int(sys.inputs.at("print-pages", default: "0"))
#assert(not for-print or print-pages > 0, message: "print edition needs --input print-pages=N")
#let gutter = if print-pages > 600 { 0.75in } else if print-pages > 400 { 0.625in } else if print-pages > 150 { 0.5in } else if print-pages > 60 { 0.125in } else { 0in }
// The ebook's measure is A4 less its margins. Print keeps 138 mm where the gutter and the
// outside safety margin allow it; the extra 1 mm holds hyphens hung into the margin.
#let text-width = pv(210mm - 2 * PAGE-MARGIN, calc.min(138mm, 7in - 0.5in - gutter - 0.5in - 1mm))
#let page-margin-inside = pv(PAGE-MARGIN, 0.5in + gutter + bleed)
#let page-margin-outside = pv(PAGE-MARGIN, 7in - 0.5in - gutter - text-width + bleed)
#let page-margin-top = 22mm + bleed
#let page-margin-bottom = 20mm + bleed

// ─── TYPE HELPERS ──────────────────────────────────────────

// Display: Engschrift in mixed case, one weight
#let display(size: 44pt, fill: fg-primary, body) = text(
  font: font-display, size: size, fill: fill, hyphenate: false,
)[#body]

// Label / kicker: mono, mixed case, no wide tracking
#let label(fill: c-steel-600, size: 7pt, body) = text(
  font: font-mono, top-edge: mono-edge, weight: 500, size: size, fill: fill,
)[#body]

#let label-sm(fill: fg-muted, body) = text(
  font: font-mono, top-edge: mono-edge, weight: 500, size: 6.2pt, fill: fill,
)[#body]

// A label tab: a filled box with paper-coloured caps in the display face
#let tab-h = 11pt
#let label-tab(name, fill: c-brand, txt: c-paper) = box(fill: fill, height: tab-h, inset: (x: 5pt),
  align(horizon, text(font: font-display, size: 9.5pt, fill: txt, tracking: 0.06em, upper(name))))

// The ISSS bolt, in yellow: one of only two places yellow survives
#let bolt(height: 12pt) = {
  let s = height / 48
  box(width: 48 * s, height: height, polygon(fill: c-yellow,
    ..((28, 2), (10, 26), (22, 26), (14, 46), (42, 20), (28, 20), (40, 2)).map(((x, y)) => (x * s, y * s))))
}

// Inline code
#let cd(body) = text(font: font-mono, top-edge: mono-edge, size: 8.2pt, fill: c-ink)[#body]

// ISSS-native emphasis
#let key(body) = text(weight: 700, fill: fg-primary)[#body]
#let hot(body) = text(weight: 700, fill: amber-txt)[#body]

// ─── COMPONENTS ────────────────────────────────────────────

// Amber-chipped mono kicker over a heavy rule
#let rule-strong() = line(length: 100%, stroke: 1.6pt + fg-primary)
#let rule-hair()   = line(length: 100%, stroke: 0.5pt + border-default)

// Light code panel: a sunken-paper panel (no fill in print), a 0.5pt ink frame, a
// line-number gutter behind a 0.5pt rule, and a mono caption above.
// `body` must be a RAW block (``` fenced ```) so that underscores, angle
// brackets and asterisks in source code are never parsed as markup.
// There is no global `show raw.where(block: true)` rule; the one here is scoped to the
// panel and builds rows from the raw lines (not raw elements), so it cannot recurse.
// Not breakable: an algorithm listing that splits across a page boundary
// reads as two fragments. All panels here fit within one page.
#let codepanel(title: none, body) = {
  block(width: 100%, breakable: false, above: 14pt, below: 14pt)[
    #if title != none {
      block(below: 3pt, sticky: true, label(size: 6.8pt, title))
    }
    #block(width: 100%, above: 0pt, breakable: false, fill: pv(bg-sunken, none), stroke: 0.5pt + c-ink)[
      // Print: smaller text, so listings fit the 7 in measure beside the gutter.
      #set text(font: font-mono, top-edge: mono-edge, size: pv(7.8pt, 7pt), fill: c-ink)
      #set par(justify: false)
      #show raw.where(block: true): it => {
        let strut = box(width: 0pt, hide[X])
        let rows = it.lines.map(l => (text(fill: c-steel-500, str(l.number)), l.body + strut)).flatten()
        grid(columns: (auto, 1fr), row-gutter: 0.62em,
          inset: (x, y) => (left: if x == 0 { 6pt } else { 7pt }, right: if x == 0 { 5pt } else { 6pt },
            top: if y == 0 { 8pt } else { 0pt }, bottom: if y == it.lines.len() - 1 { 8pt } else { 0pt }),
          align: (x, y) => if x == 0 { right } else { left },
          grid.vline(x: 1, stroke: 0.5pt + c-ink),
          ..rows)
      }
      #body
    ]
  ]
}

// Callout: a full frame on plain paper, with a label tab sitting on the top rule. The tab
// carries the meaning (Note, Warning, Verified, Info); frame and tab are blue, except the
// Warning ("trap"): a heavier ink frame and the yellow tab, the one box that stands apart.
#let callout(kind: "note", title, body) = {
  let warn = kind == "trap"
  let tab = if warn { "Warning" } else if kind == "ok" { "Verified" } else if kind == "info" { "Info" } else { "Note" }
  block(
    width: 100%, inset: (x: 11pt, top: 11pt, bottom: 9pt),
    stroke: if warn { 1.5pt + c-ink } else { 0.75pt + c-brand }, radius: 0pt,
    above: 13pt + tab-h / 2, below: 13pt, breakable: false,
  )[
    #place(top + left, dy: -11pt - tab-h / 2,
      label-tab(tab, fill: if warn { c-yellow } else { c-brand }, txt: if warn { c-ink } else { c-paper }))
    #block(above: 0pt, below: 5pt, display(size: 12pt, title))
    #set text(size: 8.6pt)
    #set par(leading: 0.62em)
    #body
  ]
}

// Spec-sheet key/value strip
#let spec(..pairs) = {
  let items = pairs.pos()
  block(width: 100%, above: 10pt, below: 10pt)[
    #table(
      columns: (auto, 1fr),
      stroke: none,
      inset: (x: 0pt, y: 3.4pt),
      column-gutter: 14pt,
      ..items.map(p => (
        label(fill: fg-muted, size: 6.2pt, p.at(0)),
        text(size: 8.4pt, weight: 500)[#p.at(1)],
      )).flatten()
    )
  ]
}

// Data table: pale-blue header row under ink display-face heads, steel hairlines
#let dtable(columns: auto, align: auto, head, ..rows) = {
  block(width: 100%, above: 13pt, below: 6pt)[
    #table(
      columns: columns,
      align: align,
      inset: (x: 7pt, y: 5.5pt),
      stroke: (x, y) => (
        top: if y == 0 { 1.5pt + fg-primary } else if y == 1 { 0.75pt + fg-primary }
             else { 0.4pt + border-default },
        bottom: none, left: none, right: none,
      ),
      // #8FB0CC is about a 44% tint, so print keeps it.
      fill: (x, y) => if y == 0 { c-brand-pale } else { none },
      // `set text` inside the header too, so that a header cell containing
      // math is shrunk to label size rather than rendering at body size.
      table.header(
        ..head.map(h => {
          set text(font: font-display, size: 9.4pt, fill: c-ink)
          show math.equation: set text(size: 8pt, fill: c-ink)
          h
        })
      ),
      // Print: cells are ragged right; justified, the narrower measure's columns open wide gaps.
      ..rows.pos().flatten().map(c => if for-print {
        set par(justify: false)
        text(size: 8.3pt)[#c]
      } else { text(size: 8.3pt)[#c] })
    )
  ]
}

// Numbered equation block
#let eqn(body, tag: none) = {
  block(width: 100%, above: 12pt, below: 12pt)[
    #grid(
      columns: (1fr, auto),
      align: (center + horizon, right + horizon),
      body,
      if tag != none { label(fill: amber-txt, size: 6.8pt)[(#tag)] } else { [] },
    )
  ]
}

// ─── DOCUMENT SHELL ────────────────────────────────────────
#let isss-doc(
  title: "",
  subtitle: "",
  author: "",
  contact: "",
  date: "",
  docid: "",
  running: "",
  copyright: "",
  abstract: none,
  meta: (),
  body,
) = {
  set page(
    width: pv(210mm, 7in + 2 * bleed), height: pv(297mm, 10in + 2 * bleed),
    margin: pv((x: PAGE-MARGIN, top: 22mm, bottom: 20mm), (inside: page-margin-inside,
      outside: page-margin-outside, top: page-margin-top, bottom: page-margin-bottom)),
    fill: pv(bg-raised, none),
    // Print keeps the running head and folio inside Lulu's 0.5 in safety margin.
    header-ascent: pv(30%, 4mm), footer-descent: pv(30%, 4mm),
    header: context {
      if counter(page).get().first() > 1 {
        block(width: 100%)[
          #grid(
            columns: (1fr, auto),
            label(fill: c-steel-500, size: 6.4pt, running),
            label(fill: c-steel-500, size: 6.4pt, docid),
          )
          #v(3pt, weak: true)
          #line(length: 100%, stroke: 0.5pt + c-steel-300)
        ]
      }
    },
    footer: context {
      block(width: 100%)[
        #line(length: 100%, stroke: 0.5pt + border-default)
        #v(3pt, weak: true)
        #grid(
          columns: (1fr, auto),
          label-sm[#if copyright != "" [#copyright — #date] else [#author — #date]],
          // Zero-pad to two digits. `display("01")` would render page 10
          // as "010", since the pattern repeats rather than widening.
          text(font: font-mono, top-edge: mono-edge, weight: 600, size: 8pt, fill: fg-primary)[
            #context {
              let n = counter(page).get().first()
              if n < 10 { "0" + str(n) } else { str(n) }
            }
          ],
        )
      ]
    },
  )

  set text(font: font-body, size: 9.4pt, fill: fg-primary, lang: "en")
  set par(justify: true, leading: 0.68em, spacing: 0.95em, first-line-indent: 0pt)
  show math.equation: set text(font: font-math, size: 9.6pt)

  // Links
  show link: it => text(fill: pv(c-brand-txt, c-ink), weight: 500)[#it]

  // Lists
  set list(marker: (text(fill: c-ink)[–], text(fill: c-steel-500)[–]), indent: 6pt, body-indent: 6pt, spacing: 0.72em)
  set enum(indent: 6pt, body-indent: 6pt, spacing: 0.72em)
  show list.item: it => block(inset: (left: 0pt))[#it]

  // Typst's built-in raw style sets its own font, so every raw element (inline and in
  // codepanel) needs this show-set rule to get font-mono. It is not a transforming rule,
  // so it does not re-fire (see the note below).
  show raw: set text(font: font-mono, top-edge: mono-edge)

  // Code is set on light panels in both editions, so both use the light theme.
  set raw(theme: "isss-print.tmTheme")

  // Inline raw
  show raw.where(block: false): it => box(
    fill: pv(bg-sunken, none), inset: (x: 2.6pt, y: 1pt), outset: (y: 2.4pt), radius: 0pt,
    text(font: font-mono, top-edge: mono-edge, size: 8.1pt, fill: c-ink)[#it],
  )

  // NOTE: there is deliberately no `show raw.where(block: true)` rule here.
  // Block code always goes through `codepanel`, which wraps a raw element;
  // a global show rule would re-fire on that element. Call it explicitly.

  // Headings
  set heading(numbering: "1.1")
  // Section opener: the data plate. One framed row, the number in a blue cell, a mono
  // line above the title.
  show heading.where(level: 1): it => {
    let n = counter(heading).get().first()
    let num = if it.numbering == none { none } else {
      let d = numbering(it.numbering, n)
      // Zero-pad to two digits without the "010" that numbering("01") gives from 10 on.
      if d.len() == 1 and d.match(regex("[0-9]")) != none { "0" + d } else { d }
    }
    let kind = if it.numbering != none and it.numbering.starts-with("A") { "Appendix" } else { "Section" }
    block(width: 100%, above: 26pt, below: 14pt, breakable: false, stroke: 0.75pt + c-ink, grid(
      columns: if num != none { (auto, 1fr) } else { (1fr,) },
      ..(if num != none { (grid.cell(fill: c-brand, inset: (x: 10pt, y: 8pt), align: center + horizon,
          display(size: 30pt, fill: c-paper, num)),) } else { () }),
      grid.cell(inset: (x: 12pt, top: 8pt, bottom: 10pt), align: left + horizon, {
        label(size: 6.8pt, (if num != none { kind + " " + num + " · " } else { "" }) + title)
        v(4pt)
        par(leading: 0.2em, justify: false, display(size: 24pt, it.body))
      })))
  }
  show heading.where(level: 2): it => block(above: 17pt, below: 8pt, breakable: false)[
    #grid(
      columns: (auto, 1fr),
      column-gutter: 8pt,
      align: (left + horizon, left + horizon),
      text(font: font-mono, top-edge: mono-edge, weight: 600, size: 8pt, fill: c-brand-txt)[#counter(heading).display(it.numbering)],
      display(size: 15.5pt, it.body),
    )
    #v(3pt, weak: true)
    #line(length: 100%, stroke: 0.75pt + c-ink)
  ]
  show heading.where(level: 3): it => block(above: 13pt, below: 5pt, breakable: false)[
    #display(size: 12.5pt, it.body)
  ]

  // ── TITLE PAGE ──
  // `pad` with negative offsets (rather than `place`) so the band stays in
  // the layout flow and the abstract below it cannot be overlapped.
  let cover-ink = pv(c-paper, c-ink)
  let cover-sub = pv(c-steel-300, c-steel-600)
  let band = block(
    width: pv(210mm, 100%), fill: pv(c-black, none),
    inset: pv((x: PAGE-MARGIN, top: 26mm, bottom: 18mm), (top: 8mm, bottom: 10mm)),
  )[
    #grid(columns: (auto, 1fr), column-gutter: 6pt, align: horizon,
      bolt(height: 12pt),
      label(fill: pv(c-brand-pale, c-brand-txt), size: 8pt)[Industrial Strength Software Services])
    #v(4pt)
    #label-sm(fill: c-steel-500)[Technical report · #docid]
    #v(4pt)
    #line(length: 100%, stroke: 0.75pt + c-steel-700)
    #v(14pt)
    #display(size: 52pt, fill: cover-ink)[#title]
    #v(10pt)
    #display(size: 18pt, fill: cover-sub)[#subtitle]
    #v(20pt)
    #grid(
      columns: (1fr, 1fr, 1fr),
      column-gutter: 10pt,
      // The credit carries its own role, so its label is hidden; it still holds the baseline.
      [#hide(label-sm[Author]) \ #v(2pt)
       #text(size: 9pt, fill: cover-ink, weight: 500)[#author]],
      ..if contact != "" {
        ([#label-sm(fill: c-steel-500)[Contact] \ #v(2pt)
          #text(font: font-mono, top-edge: mono-edge, size: 8pt, fill: cover-ink)[#contact]],)
      },
      [#label-sm(fill: c-steel-500)[Issued] \ #v(2pt)
       #text(font: font-mono, top-edge: mono-edge, size: 8pt, fill: cover-ink)[#date]],
    )
    #if copyright != "" {
      v(14pt)
      label-sm(fill: c-steel-500)[#copyright]
    }
  ]
  if for-print { block(below: 12mm, band) } else { pad(x: -PAGE-MARGIN, top: -22mm, bottom: 12mm, band) }

  if abstract != none {
    block(width: 100%, inset: (left: 0pt))[
      #label(size: 7pt)[Abstract]
      #v(5pt, weak: true)
      #rule-strong()
      #v(7pt, weak: true)
      #set text(size: 9.6pt)
      #set par(leading: 0.7em)
      #abstract
    ]
  }

  v(10pt)
  if meta.len() > 0 {
    label(size: 6.6pt)[Document control]
    v(4pt, weak: true)
    rule-hair()
    spec(..meta)
    rule-hair()
  }

  // The title page stands alone; sections then flow continuously, since the
  // data plate already reads as a section break mid-page.
  pagebreak()
  body
  // The print edition's length, for `typst query` (scripts/doc-print.sh picks the gutter).
  if for-print { context [#metadata(counter(page).final().first()) <print-page-count>] }
}
