"""Shared branding constants and artwork for VIGIL-FUSE.

This module provides the single source of truth for VIGIL-FUSE branding
used across CLI banners, PDF reports, and other output formats.
"""

from __future__ import annotations

from . import __version__

# Product identity
PRODUCT_NAME = "FUSE"
PRODUCT_FULL_NAME = "Firmware & Unified Security Engine"
ORGANIZATION = "VIGIL"
REPOSITORY_URL = "https://github.com/VIGIL-IoT/VIGIL-FUSE"
TAGLINE = "Static evidence. Explicit coverage."
CLI_FOOTER_TEXT = "LOCAL ANALYSIS / Type /help to begin"
REPORT_FOOTER_TEXT = "STATIC ANALYSIS REPORT / Coverage and limits shown below"
FOOTER_TEXT = CLI_FOOTER_TEXT
BRAND_FRAME_COLOR = "#6065D9"
BRAND_GRADIENT_STOPS = ("#DC2626", "#FB7185", "#A78BFA", "#60A5FA", "#3730FF")

# ASCII artwork (portable, used in non-Unicode terminals and PDF fallback)
ASCII_MARK = (
    "    FFFFFF   U   U   SSSSS   EEEEEE",
    "   F        U   U  S        E",
    "  FFFFF    U   U   SSSS    EEEEE",
    " F        U   U      S    E",
    "F         UUU   SSSSS   EEEEEE",
)

# Unicode artwork (fancy, used in modern terminals with UTF-8 support)
UNICODE_MARK = (
    "     ███████╗██╗   ██╗███████╗███████╗",
    "    ██╔════╝██║   ██║██╔════╝██╔════╝",
    "   █████╗  ██║   ██║███████╗█████╗  ",
    "  ██╔══╝  ██║   ██║╚════██║██╔══╝  ",
    " ██║     ╚██████╔╝███████║███████╗",
    "╚═╝      ╚═════╝ ╚══════╝╚══════╝",
)


def letter_spaced_mark(mark: tuple[str, ...], gap: int) -> tuple[str, ...]:
    """Add breathing room between the four FUSE glyphs without changing them."""
    result = []
    for row, line in enumerate(mark):
        skew = len(mark) - row - 1
        glyphs = line[skew:]
        letters = (glyphs[:8], glyphs[8:17], glyphs[17:25], glyphs[25:])
        result.append(" " * skew + (" " * gap).join(letters))
    return tuple(result)


def get_version() -> str:
    """Return the current version string."""
    return __version__


def get_branding_text() -> dict[str, str]:
    """Return all branding text as a dictionary.

    Returns:
        A dict with product identity, CLI and report footer text, and version.
    """
    return {
        "product_name": PRODUCT_NAME,
        "product_full_name": PRODUCT_FULL_NAME,
        "organization": ORGANIZATION,
        "tagline": TAGLINE,
        "footer_text": CLI_FOOTER_TEXT,
        "report_footer_text": REPORT_FOOTER_TEXT,
        "version": get_version(),
    }


def get_ascii_artwork() -> tuple[str, ...]:
    """Return the ASCII artwork tuple for PDF and non-Unicode terminals."""
    return ASCII_MARK


def get_unicode_artwork() -> tuple[str, ...]:
    """Return the Unicode artwork tuple for modern terminals."""
    return UNICODE_MARK
