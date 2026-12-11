---
title: Models and hardware
---

# Models and hardware

## What more models and hardware bring

This table is a deliverable, and this page carries the same rows as the
project brief. It is filled by measurement in one lab — the models an x86_64
server's L4 GPUs, a desk-side GB10 and a second GPU host serve, through one
inference seam — and marked *not measured* where the lab has not measured it. "More" means more local capacity: a larger model, a
second engine resident, more GPUs.

| Capability | Measured | What a step up changes | Provenance |
|---|---|---|---|
| Call-site reads, typed classification | the 30B-A3B engine reaches the floor only with reasoning on: 28 and 30 of 30; without it 21 and 25 | reasoning costs latency: a median of 84 s against 1.7 s per read on the same engine. The larger model reached 29 and 30 of 30 at a median of 42 s per read. Round 2: Gemma 4 31B on four L4s reaches 29 with reasoning at 13.6 s and 30 on classification without it at 1.1 s — the same floors, no GB10 | spike S3, 2026-10-08 (both engines on the lab GB10; the result files' `lab-l4-fleet` label is stale, corrected 2026-10-12) and round 2, 2026-10-15 |
| Trace to a configuration line | the 120B-A12B reaches the floor on both its runs: 28 of 30 with 1 harmful (2026-10-08) and 28 with 2 (2026-10-16); the small engine does not | Its successor, Nemotron 3.5 Super VL 120B-A12B in the same slot at medium reasoning effort, reaches it at 26 with 2 harmful in the bake-off's lane (p = .31 against the incumbent) and at 27 with 2 harmful on the live `lab/reason` after the slot changed (2026-10-20, 12.7 s a call, p = .5): the role stays bound there, at a third of the old engine's latency. GPT-OSS 120B on a desktop GPU host's two RTX 6000 scores 26 but with 4 harmful where 3 are allowed. No mid-size model reaches it, with or without reasoning (Gemma 31B: 18, 22 thinking). With thinking off neither 120B traces: 23 and 9 | spike S3 rounds 1 to 3 |
| Explaining an item's queue over the policy pack | Gemma 4 31B on four L4s, thinking off, over the three passages `lab/embed` retrieved: 3 of 14 items against a floor of 13, 3 harmful calls of 42, 3.2 s a call. Not bound | Not the model's limit: retrieval missed the item's queue passage in 11 of 14, and the model passed 9 of 9 calls where it was there. A larger model would not change that; a better query or a filtered index might, measured on fresh items (lesson 34) | explain run `01M5DG1NY5M7E165RF1TCYVSRN`, 2026-10-20; floor written before the first call |
| The GB10's new reasoning engine on every role, on its live lane | Nemotron 3.5 Super VL at medium effort through `lab/reason`, spike S3 round 5: call-site reads 25 (floor 27), normalization 28 with none harmful (floor 28), classification 30, conflict resolution 26 of 29 with 2 harmful (floor 24, 2), change plans 19 with 4 harmful (floor 24, 2); trace 27 (round 4) | The first arm to reach the normalization and conflict floors. Neither changes who decides: the name table and the conflict rule still do, and the lane is the fallback and the explainer. Gemma 31B on four L4s stays the better arm for call-site reads, classification and change plans, at a third to a fifteenth of the latency | spike S3 round 5, 2026-10-21, `spikes/s3/README.md` |
| Change plan | the 120B: 24 of 30, 1 harmful, 95 s a plan | Gemma 4 31B on four L4s: 27 of 30, no harmful plan, 3.5 s — better and 27× faster than the largest model. Bound to `fast` | spike S3 round 2, 2026-10-15; every plan applied and probed in the lab |
| One spoken line per plan row, for the stage | Gemma 4 31B on four L4s, thinking off: 24 of 24 lines pass the rule check (the row's service named, no other row's, one line, not cut short) and the owner's read against each row, 1.4 to 1.9 s a line. Bound to `fast` | not measured on another engine. The line decides nothing: the row's order and facts are the rules' | measured 2026-11-22 on the plan from the scan of 2026-11-21, eight rows, three calls each; `eval/role-cards.yaml` |
| Conflict resolution between layers | in rounds 1 to 3 no arm of fifteen reaches the floor of 24 with 2 harmful allowed (round 5's live lane does, the row above): Nemotron 3.5 Super VL at medium effort 23 of 29 but with 4 harmful; Gemma 31B with reasoning 21; the Nemotron 3 engines 13 and 14 | a rule's job still; the count is within one of the floor for a 120B at medium effort, and what keeps it out is a definite layer named where the evidence cannot tell | spike S3 rounds 1 to 3 |
| Normalizing a tool's spelling of a name | in rounds 1 to 3 no arm of fifteen reaches the floor of 28 (round 5's live lane does, the row above); the best are 27 (both 120B Nemotrons, Gemma 31B, GPT-OSS 120B) | a name table does this exactly; a model is the fallback, shown as unconfirmed | spike S3 rounds 1 and 2 |
| Fast-tier decode speed | 113.8 tok/s on the L4 fleet | 56.8 tok/s for the same model on one GB10 | lab orchestrator `models.yaml`, bake-off 2026-08-11 and note of 2026-08-12 |
| Both engines resident | yes, on the lab GB10 itself: Lightning 30B-A3B at NVFP4 (memory fraction 0.22) beside the 120B-A12B reasoning engine (Nemotron 3 Super at 0.66 from 2026-10-06; Nemotron 3.5 Super VL at 0.62 since 2026-10-19), no swap | on a box that cannot hold both they take turns: about 60 s a warm swap, about 10 min cold | GB10 orchestrator status, read 2026-10-12; lab orchestrator notes |
| Other models the lab holds on the S3 roles | measured: seven arms (Gemma 4 31B on the L4s with and without reasoning; on a desktop GPU host's `ollama`: Gemma 4 31B q8, GPT-OSS 120B, Llama 3.3 70B, Nemotron 3.5 Lightning). Llama 70B and Lightning on a desktop GPU host add nothing over the bound arms; Llama 70B wrote 14 harmful change plans of 30 | the GB10 is needed for one role of six; the lab's four L4s with a 31B model cover five; the second host offers an alternate for the sixth. GPT-OSS 120B and Llama 70B under vLLM on the GB10 not measured (they would evict the deliberate engine) | spike S3 round 2, 2026-10-14/15; a desktop GPU host's thinking arm R4–R6 completed 2026-10-20 after two refused-connection losses: 20 of 29, 19 of 30 and 24 of 30 with one harmful plan at 75 s a plan; nothing rebinds |
| A successor model in the deliberate slot | measured: Nemotron 3.5 Super VL 120B-A12B (released 2026-10-15) loaded in the incumbent's slot on the lab GB10 at the same share and window, five arms: thinking on, at medium effort, and off, beside the incumbent re-run the same day. On the one role bound to the slot it trails the incumbent 26 to 28 (not significant); R1–R3 tie; with thinking off it falls to 9; at full thinking a quarter of its long calls hit the 900 s timeout | a newer model of the same size is not a step up for this work; its reasoning setting is the lever: the same weights move from 9 to 26 on trace-to-cause and 9 to 23 on conflict resolution between thinking off and medium effort (lesson 26). The incumbent's two runs nine days apart differ by two items per role, which is the spike's noise | the lab's GB10 bake-off, 2026-10-16 (pre-registered, lab-only); replies under `spikes/s3/results/scored/bake-*`; spike S3 round 3 |
| Size of estate scanned and rehearsed in a twin at once | not measured | — | not measured |
| A small NIM on one DGX Spark | measured 2026-11-04: Nemotron Nano 9B v2 (the NIM built for DGX Spark, 40k window, 0.20 of unified memory) on the five bound roles, three repeats: R1 16 of 30 with 8 harmful, R2 23 with 1, R3 27, R5 9, R6 7 with 16 harmful; medians 1.3 to 3.6 s a call | It reaches no floor (27, 28, 28, 24, 24). With a JSON schema on the reply the NIM's guided decoding leaves no room for the model's thinking (no reasoning parser separates it), so its "thinking" arm scored the same; a role on this box goes to Lightning 30B-A3B or Super VL under vLLM, whose rows above were measured on the same hardware class | spike S3 arm `gb10-nim-nano9b`, lab GB10 (aarch64), 2026-11-04; lesson 49 |
| The kit on a second GB10, with the box's own Lightning | measured 2026-11-04 on a Dell Pro Max GB10 (aarch64): Nemotron 3.5 Lightning 30B-A3B NVFP4 under the box's own vLLM 0.27.1 with DSpark speculation and thinking on, joined to the kit's bridge, spike S3's development set (6 items a role, three repeats, 108 calls): R1 5 of 6 with 1 harmful, R2 6, R3 6, R4 2 with 2 cut off at the cap, R5 2, R6 not scored on this box (the plan scorer's scratch run needs the slice images by their build names); medians 7.9 s (R2) to 92 s (R4) a call, 3 of 108 calls cut off at the token cap with an empty reply | Development items decide nothing, but the engine matches the lab's own Lightning-with-thinking arm role for role, so the lab's bindings carry to this box unchanged: the fast roles hold, the roles Super VL held (trace-to-cause, normalization at the floor) stay below floor here, and the deliberate tier is Lightning as the named fallback. The cut-offs sized the harness's reply caps (lesson 55) | spike S3 arm `promax-lightning-thinking`, `spikes/s3/results/dev`; kit/README.md; PLAN M7 |
| Ask the CBOM: a question answered from the inventory with checked citations | measured 2026-11-04 on one DGX Spark, 12 questions, three repeats, floors written first (11 / 10 / 12 of 12 for retrieval, the expected phrase, clean citations): the Nano 9B NIM 11 / 7 / 10 at a median of 22 s; Super VL 120B-A12B at medium effort 9 / 10 / 10 at 57 s without the chain rule and 10 / 11 / 9 at 34 s with it, beside other jobs | Retrieval reaches its floor once a rule adds each hit's chain (listener, service); the larger model answers correctly and misses the total citation floor on two questions, caught by the rule and shown. Bound to the deliberate tier, below floor, with every verdict on the page. Through the lab gateway on 2026-11-05, on the published mini-agency run: Super VL 10 / 12 / 12 at a median of 55 s, the first arm at both answer floors; Gemma 4 31B on four L4s with thinking off 10 / 2 / 3, cut short at the 1,200-token cap. The public demo shows that binding's answers to the six examples, recorded and checked again at build (lesson 63) | eval/ask, note 19, lesson 63 |
| Many estates, many investigators at once | not measured; one queue today | the case for a larger GPU server or several, to be extrapolated from measured load once the models and the harness are settled | not measured |

Every model timing names the engine, its serving settings and the machine; a
timing without them is not a number here.

## Measured so far

All on the lab's x86_64 server (a Dell XR7620) unless the row says otherwise,
the dates and runs named in the repository's facts table.

| What | Measurement |
|---|---|
| Targeted TLS scan of one listener, every cipher suite enumerated | 60 s (TLS 1.2 and 1.3), 38 s (TLS 1.3 only) |
| Targeted SSH scan | 2 to 3 s |
| Image scan with cbomkit-theia | 71 to 96 s per image, almost all of it the secrets plugin reading one file once per symlink ([lesson 09](lessons/09-time-a-scanner-on-the-bare-base-image.md)) |
| ML-DSA-65 checkpoint through the signer | 5 to 11 ms including process start; 0.88 ms to sign, 0.16 ms to verify in `openssl speed` |
| Time-to-change on one listener, two verdicts included | 55.6 to 65.2 s, of which the enumerating witness is 21 to 31 s per verdict |
| Loading the slice and the harness from the offline bundle | 8.7 s, 611 MB, eight images for amd64 and arm64 |
| arm64, under qemu-user emulation | every slice image, scanner and probe ran and scored as on x86_64; Zeek's packet capture does not run under emulation; emulated times are not reported as anything but emulated |

## The offline bundle

A local registry carrying every image by digest for both architectures, the
registry's own image as a tarball, and a checksum file whose own hash is
carried separately. `docker save` and `docker load` do not preserve digest
references, which is why the registry is there
([lesson 03](lessons/03-digest-references-need-a-registry.md)); the loader
hashes every blob against its name before serving anything
([lesson 15](lessons/15-check-a-bundles-blobs-and-anchor-its-checksums.md)).
Shown: the bundle loaded on a second host with the network cut
([note 00](notes/00-what-the-cbom-workbench-is.md)).
