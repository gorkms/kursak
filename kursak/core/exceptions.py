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


class ArchiveError(TriageError):
    """Base exception for archive processing errors."""


class ArchiveBombError(ArchiveError):
    """Raised when an archive exceeds safety resource limits."""


class ArchiveSecurityError(ArchiveError):
    """Raised when an archive contains malicious traversal entries (Zip Slip)."""


class ArchivePasswordError(ArchiveError):
    """Raised when password-protected archive cannot be decrypted with provided/default passwords."""
