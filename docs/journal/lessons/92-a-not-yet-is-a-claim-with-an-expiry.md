---
id: lesson-92-a-not-yet-is-a-claim-with-an-expiry
type: lesson
title: "A sentence that says \"not yet\" is a claim with an expiry; before a wider reading, search for every one and read it against what was done since"
date: 2026-12-11
audience: [engineer, architect, leader]
rung: all
tags: [publication, qa]
one_line: "When a result lands, the entry's claims and body are updated and its Scope paragraph, its \"not yet\" sentences and the pages that summarize it are not. The document then contradicts itself, and a careful reader finds it in minutes. These sentences can be found by search, and each is checked by one question: has this happened since?"
claims:
  - text: "Six independent readers of the public tree (about 180,000 words in about 150 documents) graded 21 findings must-fix; 12 of the 21 were a statement that later work had overtaken: a Scope paragraph saying a thing was not run beside the claim reporting its result, a page saying a rehearsal was still to be shown after it was done, a table giving a role's best score from before the round that beat it. The other nine were five slips of arithmetic or naming, three statements at odds with their own definition or provenance, and one file that should not have been in the tree."
    provenance: "review of 2026-12-11 on the export of commit 9680a2d, six readers each given a share and the style guide and asked to verify each finding against the file; counted from their reports, with every finding checked against the source, and for counts against the run's own files, before a change was made"
reuse: [runbook, whitepaper]
---

# A sentence that says "not yet" is a claim with an expiry; before a wider reading, search for every one and read it against what was done since

## The rule

Treat every statement of absence in a published document ("not yet run", "still
to be shown", "is the next item", "waits for approval", "after the next scan")
as a dated claim that later work will falsify. Before the document goes to
more readers, find every one by search and ask of each: has this happened
since? If it has, the sentence is replaced by the result or a link to it.

## Why

A result is recorded where the author is looking: a new claim in the header, a
new paragraph in the body, a new row in a table. The sentences it falsifies
are elsewhere. They sit in the entry's Scope paragraph, written when the
entry was new; in a summary page that copied a table once; in the overview's
list of what is not built. Nothing fails when they are left: the tests pass,
the links resolve, the build is strict and clean.

The reader sees it differently. A note whose header says a change was applied
and verified, and whose Scope says the change waits for approval, has two
claims that cannot both be true, and the reader cannot tell which is current.
One such pair costs the trust that every measured number in the entry was
written to earn.

The style of the entries does not prevent this. "State what is true now"
governs how a sentence is written, and a statement of absence written in the
present tense is the form most certain to stop being true.

## When it applies

Before any publication or handover, and whenever a result lands that an
earlier entry said was missing. It applies most to three places: Scope and
"not covered" sections; pages that restate another document's table or list;
and an overview that summarizes entries which keep changing.

It does not apply to a limit that is a property of the method ("a passive
reading cannot see a TLS 1.3 certificate"). That is not waiting on anything.

## How to apply it

Search the published text for the forms absence takes:

```sh
grep -rnoiE "not yet|still to be|after the next scan|waits for|is not built|has not been run|is due|the next item" \
  README.md BRIEF.md ROADMAP.md site_src/*.md docs/journal/notes docs/journal/lessons
```

For each hit, find the result if there is one (the entry's own claims are the
first place to look) and rewrite the sentence as what is true, with the date
as provenance. Where a page restates a table held elsewhere, generate it from
the source or copy it whole; a hand-kept copy is out of step by the second
edit. When a result is recorded, search for the entry's own "not" sentences in
the same change.

A reader who was not the author finds these faster than the author does,
because the reader has no memory of which sentence is the old one
([note 27](../notes/27-what-a-review-by-many-independent-readers-finds.md)).
