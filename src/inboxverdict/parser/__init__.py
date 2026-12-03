"""Turn raw .eml bytes into structured, inert data."""

from inboxverdict.parser.eml import parse_eml, parse_eml_file

__all__ = ["parse_eml", "parse_eml_file"]
