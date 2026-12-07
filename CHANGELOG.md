# Changelog

## 1.0.7 (unreleased)

- Files that are not valid UTF-8 are scanned with the bad bytes replaced and reported as `BREAKPOINT-ENCODING`, instead of being skipped silently. Unreadable files, and binary content in a source file, are reported as `BREAKPOINT-SKIPPED`.

## 1.0.6

- XSS sanitizer skip applies per sink, not per file. See the GitHub release notes for 1.0.6 and earlier.
