---
id: lesson-91-a-time-dependent-test-fixes-both-clocks-or-neither
type: lesson
title: "A test that compares two times fixes both clocks or neither; a fixed date set against the real clock passes until that date arrives"
date: 2026-12-04
audience: [engineer]
rung: all
tags: [qa, verification]
one_line: "A test that needs one time to be later than another, and gets one from a patched clock and the other from the machine's, encodes today's date in its result. It passes until the fixed date is reached and then fails with no change to the code. Fix both times, or derive the fixed one from the real one."
claims:
  - text: "A test of the rule that an event may not be stamped before the checkpoint it follows patched the signer's clock to 2026-12-01 and stamped the event from the machine's clock. It passed on every run from the day it was written until 2026-12-01 and failed on every run after, with the code under test unchanged."
    provenance: "tests/test_f47.py, test_an_event_stamped_behind_the_checkpoint_it_follows_fails; found failing 2026-12-04 on xr7620 (x86_64, Python 3.12) on the unchanged tree; passes with the signer's clock at 2098-12-01"
reuse: [runbook]
---

# A test that compares two times fixes both clocks or neither; a fixed date set against the real clock passes until that date arrives

## The rule

When a test depends on the order of two times, take both from the same place:
patch both clocks to stated values, or derive the one you patch from the real
one ("now plus a year"). Do not set a date the calendar will reach within the life of the code against
the machine's clock.

## Why

The test says "a checkpoint signed in the future, then an event stamped now,
must be refused". Written with a constant, "the future" is a date a few
months ahead, and "now" is whatever the machine says. The assertion holds
only while the constant is ahead of the machine. On the day the calendar
passes it the two times change order, the code correctly finds nothing wrong,
and the test fails.

The failure arrives with whatever change happens to be in the tree that day,
and is first read as that change's fault. Nothing in the diff explains it,
because nothing in the repository changed: the input that moved is the date.

The opposite constant is safe: a date in the past stays in the past. The
quiet relative of this defect is a fixture that must still be valid, a
certificate or a token, whose expiry is a fixed date the suite will reach.

## When it applies

Any test whose result depends on a comparison between a time it states and a
time it reads: expiry, not-before and not-after, retention, ordering of
signed events, an authorization's end date. It does not apply to a test that
only formats or parses a stated time.

## How to apply it

In order of preference:

1. Patch every clock the comparison reads, so the test states both times and
   runs the same on any day.
2. Derive the stated time from the real one, with a margin far larger than a
   test run.
3. Where neither is practical, put the constant beyond the life of the code
   and say so beside it. This is the last resort, and it is what the test
   above does:

```python
# tests/test_f47.py
monkeypatch.setattr(pqch.signer, "utc_now", lambda: "2098-12-01T00:00:00.000Z")
```

When a test fails with a change that cannot have touched it, run it on the
unchanged tree before reading the diff, and search the test for a year:

```sh
git worktree add /tmp/clean HEAD
(cd /tmp/clean && uv run python -m pytest tests/test_f47.py -q)
git worktree remove /tmp/clean
grep -nE '20[2-9][0-9]-[01][0-9]-[0-3][0-9]' tests/*.py
```

Fixtures with a lifetime (certificates, signed tokens, an authorization with
an end date) are the same defect in a file: generate them in the test, or
record the expiry where the suite checks it before it is reached.
