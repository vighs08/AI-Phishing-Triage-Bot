"""Exceptions whose messages are safe to show to the user as-is."""


class InboxVerdictError(Exception):
    """Base class for every expected failure."""


class ConfigError(InboxVerdictError):
    """The configuration file is missing or invalid."""


class EmailParseError(InboxVerdictError):
    """The input is not a usable email message."""


class MailboxError(InboxVerdictError):
    """The mailbox could not be read."""


class AIProviderError(InboxVerdictError):
    """The AI verdict could not be obtained."""


class PDFExportError(InboxVerdictError):
    """The PDF could not be produced."""
