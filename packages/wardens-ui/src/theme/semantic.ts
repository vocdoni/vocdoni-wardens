import { defineSemanticTokens } from '@chakra-ui/react'

/**
 * Semantic tokens implementing the vocdoni.io recipe (DESIGN.md): warm cream
 * surfaces, a single warm ink whose alpha tiers produce every text and line
 * color, and the deep Vocdoni green as the one chrome accent. Dark mode
 * mirrors the same recipe — ink and cream swap roles, the green lightens.
 *
 * The ink hierarchy (on cream): 100% headings/body, 64% muted, 55% faint
 * labels, 10% hairline borders, 7% hover tints. Deriving everything from one
 * ink at fixed alphas is what keeps the surfaces coherent — do not introduce
 * separate gray values here.
 */

const INK = 'oklch(0.24 0.013 106)'
const CREAM_INK = 'oklch(0.955 0.011 97)' // the "ink" of dark mode

const ink = (alpha: number) => `oklch(0.24 0.013 106 / ${alpha})`
const creamInk = (alpha: number) => `oklch(0.955 0.011 97 / ${alpha})`

// @deprecated: use the chakra built-in `bg` token directly
const chakra = {
  body: {
    bg: {
      value: '{colors.bg}',
    },
  },
}

// @deprecated: use the chakra built-in `fg`/`fg.muted` tokens directly
const texts = {
  primary: {
    value: '{colors.fg}',
  },
  subtle: {
    value: '{colors.fg.muted}',
  },
  dark: {
    value: '{colors.fg.muted}',
  },
}

export const colors = defineSemanticTokens.colors({
  chakra,
  // The page sits a step deeper into the cream than the site's body so card
  // panels visibly lift off it on standard-gamut screens — the light-mode
  // mirror of how dark mode separates its surfaces. Order, page-relative:
  // muted < emphasized < DEFAULT (page) < subtle (callouts) < panel (cards).
  bg: {
    DEFAULT: {
      value: {
        _light: 'oklch(0.962 0.022 97)', // tinted cream, never white
        _dark: '{colors.brand.650}',
      },
    },
    subtle: {
      value: {
        _light: 'oklch(0.978 0.016 97)',
        _dark: 'oklch(0.235 0.012 107)',
      },
    },
    muted: {
      value: {
        _light: 'oklch(0.93 0.033 97)', // deeper cream band
        _dark: 'oklch(0.27 0.013 106)',
      },
    },
    panel: {
      value: {
        _light: 'oklch(0.992 0.008 97)', // near-white cream card surface
        _dark: 'oklch(0.235 0.012 107)',
      },
    },
    emphasized: {
      value: {
        _light: 'oklch(0.915 0.03 97)',
        _dark: 'oklch(0.3 0.013 106)',
      },
    },
    // Dark "terminal window" for code/JSON surfaces, regardless of color mode
    code: {
      value: {
        _light: 'oklch(0.235 0.012 107)',
        _dark: 'oklch(0.185 0.011 107)',
      },
    },
  },
  fg: {
    DEFAULT: {
      value: {
        _light: INK,
        _dark: CREAM_INK,
      },
    },
    muted: {
      value: {
        _light: ink(0.64),
        _dark: creamInk(0.72),
      },
    },
    subtle: {
      value: {
        _light: ink(0.55),
        _dark: creamInk(0.55),
      },
    },
    code: {
      value: creamInk(0.92),
    },
  },
  border: {
    DEFAULT: {
      value: {
        _light: ink(0.1), // hairline: ink at 10%
        _dark: creamInk(0.12),
      },
    },
    muted: {
      value: {
        _light: ink(0.07),
        _dark: creamInk(0.08),
      },
    },
    subtle: {
      value: {
        _light: ink(0.05),
        _dark: creamInk(0.06),
      },
    },
    emphasized: {
      value: {
        _light: ink(0.2),
        _dark: creamInk(0.24),
      },
    },
    // @deprecated: use the chakra built-in `border` token directly
    dashboard: {
      value: '{colors.border}',
    },
    pagination: {
      active: {
        value: {
          _light: '{colors.gray.700}',
          _dark: '{colors.gray.500}',
        },
      },
    },
  },
  // The Vocdoni green accent: links, icons, in-page emphasis.
  primary: {
    DEFAULT: {
      value: {
        _light: '{colors.primary.500}',
        _dark: '{colors.primary.300}',
      },
    },
    emphasized: {
      value: {
        _light: '{colors.primary.600}',
        _dark: '{colors.primary.200}',
      },
    },
  },
  // Eyebrow/status punctuation dot — the only place the yellow exists.
  signal: {
    DEFAULT: {
      value: {
        _light: '{colors.signal.500}',
        _dark: '{colors.signal.500}',
      },
    },
  },
  // colorPalette is pinned to gray, so this is the app-wide focus ring.
  gray: {
    focusRing: {
      value: {
        _light: '{colors.primary.500}',
        _dark: '{colors.primary.300}',
      },
    },
  },
  // Chart colours: the dataviz reference palette, stepped per mode and checked
  // with its validator against the panel surface. Series order is fixed.
  viz: {
    s1: { value: { _light: '#2a78d6', _dark: '#3987e5' } },
    s2: { value: { _light: '#eb6834', _dark: '#d95926' } },
    s3: { value: { _light: '#1baf7a', _dark: '#199e70' } },
    s4: { value: { _light: '#eda100', _dark: '#c98500' } },
    s5: { value: { _light: '#e87ba4', _dark: '#d55181' } },
    s6: { value: { _light: '#008300', _dark: '#008300' } },
    s7: { value: { _light: '#6250d6', _dark: '#9085e9' } },
    s8: { value: { _light: '#e34948', _dark: '#e66767' } },
    // State colours, always shown with an icon and a label.
    good: { value: { _light: '#008300', _dark: '#008300' } },
    warning: { value: { _light: '#eda100', _dark: '#c98500' } },
    critical: { value: { _light: '#d03b3b', _dark: '#d03b3b' } },
    neutral: { value: { _light: ink(0.4), _dark: creamInk(0.45) } },
    // The unfilled part of a meter: a faint step of the series 1 blue.
    track: { value: { _light: '#cde2fb', _dark: '#0d366b' } },
    grid: { value: { _light: ink(0.08), _dark: creamInk(0.1) } },
    axis: { value: { _light: ink(0.22), _dark: creamInk(0.26) } },
  },
  input: {
    placeholder: {
      value: '{colors.fg.subtle}',
    },
  },
  // @deprecated: use the chakra built-in `border` token directly
  table: {
    border: {
      value: '{colors.border}',
    },
  },
  tabs: {
    tab: {
      color: {
        value: '{colors.fg.muted}',
      },
      active: {
        color: {
          value: '{colors.fg}',
        },
        bg: {
          value: {
            // The panel white, not the page cream — the raised pill must lift
            // off the muted track the same way cards lift off the page.
            _light: '{colors.bg.panel}',
            _dark: creamInk(0.14),
          },
        },
      },
    },
    bg: {
      value: {
        _light: 'oklch(0.936 0.033 97)',
        _dark: creamInk(0.08),
      },
    },
  },
  texts,
})

const semanticTokens = {
  colors,
}

export default semanticTokens
