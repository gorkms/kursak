"""Custom exception hierarchy for kursak."""


class KursakError(Exception):
    """Base exception for all kursak controlled errors."""


class TriageError(KursakError):
    """Generic analysis pipeline error."""


class FileAccessError(TriageError):
    """Raised when a target file cannot be safely read."""


class FileTooLargeError(FileAccessError):
    """Raised when a target exceeds the configured maximum size."""


class EmptyFileError(FileAccessError):
    """Raised when an empty file is submitted."""


class UnsupportedFormatError(TriageError):
    """Raised when a module cannot analyze the supplied file type."""
