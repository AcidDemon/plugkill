# Contributing

## Before you open a pull request

Run these from the repository root. CI runs the same commands.

```sh
cargo fmt --check
cargo clippy -- -D warnings
cargo test
.github/scripts/check-prose.sh
nix develop -c cargo clippy -p plugkill-gui --all-targets -- -D warnings
nix develop -c cargo test -p plugkill-gui
```

The prose check needs GNU grep. The dev shell has it.

## Comments

A comment is for the person who maintains the code next. It says why, or
what the code can't show: a kernel quirk, a lock order, a case that was
tried and failed.

A comment that says what the next line does is deleted, not reworded. So
is a label over a block (`// USB check`), a doc comment that repeats the
item's name, and a note that only made sense to the reviewer of the change
that added it.

## Comments that point outside the repo

A comment does not point at a design document or a task tracker that a
maintainer cannot open.

`check-prose.sh` fails on a design-document tag such as `(K1)`, `Spec K1`,
or `K1.` at the start of a comment, on the marker `ponytail`, and on a task
number such as `INV-123`.

CI can't tell a tag used as a word in a sentence from one that points at a
document, and it can't catch "the spec" when that document is not in the
repo. Leave those out in review.

## Banned characters

`check-prose.sh` fails on these in any tracked text file:

- U+2013 en dash and U+2014 em dash
- U+2018, U+2019, U+201C and U+201D curly quotes
- U+2026 ellipsis
- U+00A0 no-break space
- U+2192 rightwards arrow
- U+2600 to U+27BF and U+1F000 to U+1FAFF, emoji and dingbats

## Banned words

In any form: robust, seamless, comprehensive, leverage, delve, crucial,
utilize, "ensure that", "worth noting".

## What CI can't check

No sales pitch in the README, no lists of three adjectives, no emoji.

## The way out

When a banned word is the real name of something, such as the POSIX robust
mutex, put `prose-ok` in a comment on the same line and the check skips it.
