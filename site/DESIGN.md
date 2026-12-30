# ZenLog site design

`site/index.html` is one self-contained file. It loads nothing from the network, so it works offline and from a local folder. It shares its look with the ZenPeek, ZenGrep, ZenFind, and ZenGit sites.

## Colour

| Role | Paper Light | Lab Dark |
| :--- | :--- | :--- |
| Page | `#F5F4EE` | `#111214` |
| Card | `#ECEAE1` | `#171A1E` |
| Control | `#FAF9F5` | `#1D2127` |
| Border, 1px | `#D8D5CA` | `#282D34` |
| Main text | `#141615` | `#E6EDF3` |
| Secondary text | `#565E66` | `#9198A1` |
| Accent | `#1E6B24` | `#B8F23A` |

- The accent marks the failure, the `zlog` bar, the selected control, and keyboard focus. Nothing else.
- No other hues, gradients, glows, or blurs. In log output, noise is grey and failures are full-strength text, so weight carries the meaning.
- The theme follows the system setting before first paint. The header button overrides it and saves the choice as `zenlog-theme`.

## Type

- Text: `Inter`, `Adwaita Sans`, then the system font.
- Commands and log output: `JetBrains Mono`, then the system monospace font.
- Numbers use `tabular-nums`.

## Words

- No em-dashes or en-dashes. Use commas, colons, parentheses, or full stops.
- A headline speed says "up to". Every number on the page also appears in `docs/BENCHMARKS.md`.
- Say what the reader gets before how it works.

## Layout

- No sideways page scroll from 320px to 1440px. Log output scrolls inside its own box, because wrapping would break its alignment.
- Every control is at least 44 by 44px. Any form field uses at least 16px text on phones, so iOS does not zoom in.
- Tables turn into stacked rows on narrow screens.
- Motion is limited to short transitions, and is off when the reader asks for reduced motion.

## Interactive parts

1. **Log simulator.** Three failures (Kubernetes, Node, Go), four views each: the raw log, the digest, `around`, and `diff`. The output was captured from the real `zlog` 0.1.0 on generated 50,000-line logs and is not written by hand. The raw view shows the last 40 lines, which is what `tail` would give you. If the output format changes, capture it again. Token counts are estimates at 4 bytes per token.
2. **Benchmark explorer.** Switches between log sizes, and between time and memory. Bars are scaled within each pair.
3. **Worker explorer.** Shows how many workers `zlog` uses as a machine gets busier.

Without JavaScript, the page still shows the first digest, the install command, and all the text.

## Publishing

`.github/workflows/pages.yml` copies `assets/brand/social-card-1280x640.png` next to the page for link previews, then publishes `site/`.
