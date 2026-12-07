# Changelog

## 1.0.7 (unreleased)

- Files that are not valid UTF-8 are scanned with the bad bytes replaced and reported as `BREAKPOINT-ENCODING`, instead of being skipped silently. Unreadable files, and binary content in a source file, are reported as `BREAKPOINT-SKIPPED`.
- A UTF-8 byte-order mark no longer causes a false `PY-SYNTAX`, and UTF-16 files with a BOM are decoded and scanned instead of being treated as binary.

## 1.0.6

- XSS sanitizer skip applies per sink, not per file. See the GitHub release notes for 1.0.6 and earlier.
