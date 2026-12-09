"""Input, password policy, and evidence file upload validators."""

import codecs
from pathlib import Path
import re

import filetype
from werkzeug.utils import secure_filename


MIN_PASSWORD_LENGTH = 10

ALLOWED_EVIDENCE_EXTENSIONS = (
    "jpg",
    "jpeg",
    "png",
    "pdf",
    "mp4",
    "mp3",
    "txt",
    "csv",
)

BINARY_EXTENSION_SIGNATURES = {
    "jpg": {"jpg"},
    "jpeg": {"jpg"},
    "png": {"png"},
    "pdf": {"pdf"},
    "mp4": {"mp4"},
    "mp3": {"mp3"},
}

CANONICAL_MIME_TYPES = {
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "pdf": "application/pdf",
    "mp4": "video/mp4",
    "mp3": "audio/mpeg",
    "txt": "text/plain",
    "csv": "text/csv",
}

_DANGEROUS_PREFIXES = (
    b"MZ",          # Windows PE/DLL/EXE
    b"\x7fELF",     # Linux ELF
    b"\xfe\xed\xfa", # Mach-O
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"PK\x03\x04",  # ZIP / JAR / DOCX / APK
    b"%PDF-",       # PDF disguised as text
)


def validate_password_strength(password: str) -> list[str]:
    """Return a list of password policy violation messages (empty if valid)."""
    errors: list[str] = []
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if not re.search(r"[A-Z]", password or ""):
        errors.append("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password or ""):
        errors.append("Password must contain at least one lowercase letter.")
    if not re.search(r"\d", password or ""):
        errors.append("Password must contain at least one digit.")
    if not re.search(r"[^A-Za-z0-9]", password or ""):
        errors.append("Password must contain at least one special character.")
    return errors


def validate_evidence_filename(raw_filename: str | None) -> tuple[bool, str, str, str | None]:
    """Validate uploaded filename against path traversal and the 8-format allowlist.

    Returns (valid, safe_original_filename, extension, error_message).
    """
    if not raw_filename or not raw_filename.strip():
        return False, "", "", "An evidence file must be selected for upload."

    if "\x00" in raw_filename or ".." in raw_filename or "/" in raw_filename or "\\" in raw_filename:
        return (
            False,
            "",
            "",
            "Invalid filename: path traversal or directory characters are not allowed.",
        )

    safe_name = secure_filename(Path(raw_filename).name)
    if not safe_name or "." not in safe_name:
        return False, "", "", "Filename must include a valid file extension."

    ext = safe_name.rsplit(".", 1)[-1].lower()
    if ext not in ALLOWED_EVIDENCE_EXTENSIONS:
        allowed_list = ", ".join(e.upper() for e in ALLOWED_EVIDENCE_EXTENSIONS)
        return (
            False,
            safe_name,
            ext,
            f"Unsupported file format '.{ext}'. Allowed formats: {allowed_list}.",
        )

    return True, safe_name, ext, None


def validate_evidence_signature(header_bytes: bytes, extension: str) -> tuple[bool, str, str | None]:
    """Verify file magic bytes or text encoding match the declared extension.

    Ignores browser-supplied Content-Type and assigns canonical MIME type server-side.
    Returns (valid, canonical_mime_type, error_message).
    """
    ext = extension.lower()
    if not header_bytes:
        return False, "", "Uploaded evidence file is empty."

    if any(header_bytes.startswith(prefix) for prefix in _DANGEROUS_PREFIXES) and ext != "pdf":
        return False, "", "Executable or mismatched binary signature rejected."

    detected = filetype.guess(header_bytes)

    if ext in BINARY_EXTENSION_SIGNATURES:
        expected_kinds = BINARY_EXTENSION_SIGNATURES[ext]
        if detected is None or detected.extension not in expected_kinds:
            detected_label = detected.extension if detected else "unknown"
            return (
                False,
                "",
                f"File signature mismatch: '.{ext}' does not match detected content ({detected_label}).",
            )
        return True, CANONICAL_MIME_TYPES[ext], None

    if ext in ("txt", "csv"):
        if detected is not None:
            return (
                False,
                "",
                f"File signature mismatch: binary content ({detected.extension}) is not allowed as '.{ext}'.",
            )
        if b"\x00" in header_bytes:
            return False, "", f"Binary null bytes are not permitted in '.{ext}' files."
        try:
            decoder = codecs.getincrementaldecoder("utf-8-sig")()
            decoder.decode(header_bytes, final=False)
        except UnicodeDecodeError:
            return False, "", f"Invalid text encoding for '.{ext}' evidence file."
        return True, CANONICAL_MIME_TYPES[ext], None

    return False, "", "Unsupported evidence format."
