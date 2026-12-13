import unittest

from vigil_fuse.branding import (
    CLI_FOOTER_TEXT,
    FOOTER_TEXT,
    REPORT_FOOTER_TEXT,
    UNICODE_MARK,
    get_branding_text,
    letter_spaced_mark,
)


class BrandingTests(unittest.TestCase):
    def test_cli_and_report_footers_have_separate_branding_fields(self) -> None:
        branding = get_branding_text()

        self.assertEqual(CLI_FOOTER_TEXT, FOOTER_TEXT)
        self.assertEqual(CLI_FOOTER_TEXT, branding["footer_text"])
        self.assertEqual(REPORT_FOOTER_TEXT, branding["report_footer_text"])
        self.assertNotEqual(CLI_FOOTER_TEXT, REPORT_FOOTER_TEXT)

    def test_letter_spaced_mark_preserves_the_artwork_glyphs(self) -> None:
        spaced = letter_spaced_mark(UNICODE_MARK, gap=2)
        unspaced = letter_spaced_mark(UNICODE_MARK, gap=0)

        self.assertEqual(len(UNICODE_MARK), len(spaced))
        self.assertNotEqual(unspaced, spaced)
        for source, rendered in zip(UNICODE_MARK, spaced, strict=True):
            source_glyphs = "".join(character for character in source if not character.isspace())
            rendered_glyphs = "".join(
                character for character in rendered if not character.isspace()
            )
            self.assertEqual(source_glyphs, rendered_glyphs)


if __name__ == "__main__":
    unittest.main()
