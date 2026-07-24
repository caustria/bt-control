#!/usr/bin/env python3
"""UI contract tests for the tick-ruler lamp controller."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from web import HTML  # noqa: E402

THEME_TOKENS = ("bg", "ink", "mute", "line", "line-hi", "accent")


def _rule_body(selector: str) -> str:
    """Return the declaration block for a CSS selector like ':root' or ':root.dark'."""
    start = HTML.index(selector + "{") + len(selector) + 1
    end = HTML.index("}", start)
    return HTML[start:end]


def _theme_colors(body: str) -> dict:
    return {t: v for t, v in re.findall(r"--([\w-]+):#([0-9a-fA-F]{6})", body)}


class TickRulerUiTest(unittest.TestCase):
    def test_dark_theme_is_the_default(self):
        self.assertIn('<html lang="en" class="dark">', HTML)

    def test_has_light_and_dark_themes_and_a_toggle(self):
        self.assertIn(":root{", HTML)
        self.assertIn(":root.dark{", HTML)
        self.assertIn('id="theme"', HTML)
        self.assertIn("classList.toggle('dark')", HTML)

    def test_dark_palette_is_the_exact_inverse_of_the_light_palette(self):
        light = _theme_colors(_rule_body(":root"))
        dark = _theme_colors(_rule_body(":root.dark"))
        for token in THEME_TOKENS:
            self.assertIn(token, light, f"missing light --{token}")
            self.assertIn(token, dark, f"missing dark --{token}")
            for i in range(0, 6, 2):
                lo = int(light[token][i:i + 2], 16)
                da = int(dark[token][i:i + 2], 16)
                self.assertEqual(255 - lo, da, f"--{token} is not inverted")

    def test_dimmer_is_a_tick_ruler_with_taller_quarter_lines(self):
        self.assertIn('id="brightness"', HTML)
        self.assertIn('class="ticks"', HTML)
        major = int(re.search(r"\.ticks i\.major\{height:(\d+)px", HTML).group(1))
        quarter = int(re.search(r"\.ticks i\.quarter\{height:(\d+)px", HTML).group(1))
        self.assertGreater(quarter, major)
        # 25 / 50 / 75% ticks (indices 10/20/30 of 0..40) are the quarter lines
        self.assertIn("i===10||i===20||i===30", HTML)

    def test_shade_tracks_the_cursor_in_both_themes(self):
        self.assertIn('class="shade"', HTML)
        self.assertIn("rgba(var(--shade)", HTML)
        self.assertIn("shade.style.right=(100-l)+'%'", HTML)
        self.assertIn("shade.style.left=l+'%'", HTML)
        self.assertNotIn("lit?l", HTML)

    def test_whole_ruler_is_a_drag_target_on_touch_and_mouse(self):
        self.assertRegex(HTML, r"\.ruler\{[^}]*touch-action:none")
        self.assertIn("ruler.addEventListener('pointerdown'", HTML)
        self.assertIn("ruler.addEventListener('pointermove'", HTML)
        self.assertIn("ruler.setPointerCapture(e.pointerId)", HTML)
        self.assertIn("e.clientX-rect.left", HTML)
        self.assertIn("slider.focus({preventScroll:true})", HTML)

    def test_has_low_and_full_power_presets_below_power_buttons(self):
        on = HTML.index('data-power="1"')
        off = HTML.index('data-power="0"')
        low = HTML.index('data-preset="10"')
        full = HTML.index('data-preset="100"')
        self.assertGreater(low, on)
        self.assertGreater(low, off)
        self.assertGreater(full, low)

    def test_header_omits_the_node_identifier(self):
        self.assertNotIn("NODE 0002", HTML)


if __name__ == "__main__":
    unittest.main()
