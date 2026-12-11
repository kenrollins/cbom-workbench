# Technical notes

One question per note. Read `../STYLE.md` before writing one. A note is written
when the project can answer its question with measured or cited evidence.

A note's number is its place in the plan below and never changes; notes are
written out of order, as the project becomes able to answer them. Note 00 is
the overview and is rewritten as the project advances.

## What a provenance line may cite that is not published

Provenance names where a number or a rule came from, so that the author can
trace it. Some of those sources are kept privately and are not in the public
repository: the design reviews (cited as "M0 review", "M0A review", "M0B
review" or a finding number such as F-44 or FR-01), the build plan and its
milestones (M0 to M10), the raw result files of the spikes (under
`spikes/*/results/`), and commit hashes of the private working history. A
citation of one of these says the claim was checked there; what a reader can
check is the claim itself, against the code, the tests and the published
run's record.

## Written

| # | Question | Rung |
|---|---|---|
| 00 | What is the CBOM workbench, and what has it shown so far? | all |
| 01 | What is a CBOM, and what is in one? | all |
| 03 | What does federal policy require, and by when? | all |
| 05 | What can be seen on the wire, on a host and in code — and what cannot? | enumerated |
| 06 | How does a finding become a dependency chain? | structured |
| 07 | How is a migration priority computed? | managed |
| 08 | What does "verified" mean for a cryptographic change? | agile |
| 12 | What does an auditable record of agent work contain? | all |
| 13 | Where do language models belong in this pipeline, and where not? | all |
| 15 | What do the open-source scanners cover, and what is built on top? | enumerated |
| 16 | What does a CBOM make possible once it exists? | all |
| 17 | How does a CBOM become a migration plan, and why can't a list of systems? | managed |
| 18 | What is the workbench built from, why each part, and what would an enterprise run in its place? | all |
| 19 | How is a question to the CBOM answered, and how is the answer checked without asking a model? | structured |
| 20 | How is one server inventoried as an estate, below its operating system as well as on the wire, and planned from its CBOM? | structured |
| 21 | What does a federal authorization ask of a CBOM tool itself, and where does the workbench stand? | all |
| 22 | What does "compatible" mean for one CBOM entry, and what cannot be told from the evidence? | managed |
| 23 | What can a supplier's attestation stand in for in a CBOM, and what can it not? | structured |
| 24 | What does a later phase need from a discovery phase, field by field, and where does each field come from? | managed |
| 25 | How much of an estate's cryptography can a tool reach, by asset class, and how is the rest kept from disappearing into a coverage figure? | enumerated |
| 26 | What does a discovery-and-planning phase ask of a CBOM tool, and what does this one answer, measured? | all |
| 27 | What does a review by many independent readers, each checked by a skeptic, find in a system its tests pass? | all |

## Planned

| # | Question | Rung |
|---|---|---|
| 02 | What can an agency answer at each rung of the maturity ladder? | all |
| 04 | Why are key establishment and signatures on different clocks? | managed |
| 09 | What does crypto agility look like as a measurement? | agile |
| 10 | Why is a validated module a separate clock from an algorithm? | managed |
| 11 | What changes for national security systems under CNSA 2.0? | managed |
| 14 | What does each step up in models or hardware change, by measurement? | all |
