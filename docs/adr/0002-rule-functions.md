# ADR 0002: Rules as functions taking a context object (follow-up to ADR 0001)

- Status: proposed. Recorded on 2026-12-22 by the maintainer's amendment 2 to ADR 0001; to be decided after the
  ADR 0001 split is complete.

## Context

ADR 0001 moves each rule domain into its own module as a mixin class on `Scanner`. That keeps every check's body
unchanged during the split, but a check still reaches into the scanner's state (`self.add`, `self.text`,
`self.routes`, `self.root`, ...). A rule's inputs and outputs are implicit, and a new rule has to know the mixin
conventions.

## Proposal

After the split, convert each mixin method into a rule function with an explicit signature, for example
`def check(ctx: Context) -> None`. `Context` gives the read-only inputs (files and their text, routes, config, the
scan root) and one way to report (`ctx.add(...)`). Each rule module registers its rules (metadata plus the functions
that report them), and the scanner runs the registered functions.

## Why

- Criterion 8 (adding a rule touches at most two files: the rule's module and its fixture folder) is then met by
  construction, not by convention.
- Rules become testable alone, with a small `Context`, which helps the per-rule fixtures and mutation testing.

## To decide

The `Context` interface, the order checks run in (some read what earlier phases computed, such as routes), how
per-file and whole-project rules differ, and how the conversion is gated (same gates as ADR 0001: findings identical
against the baseline, scan time within 5%).
