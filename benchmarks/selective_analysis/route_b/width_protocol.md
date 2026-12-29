# Width protocol (Study 11): new projects and wider inputs

**Status: DRAFT of 29 December 2026. The author has decided the open points (last section). The panel does not
exist yet, nothing is frozen or registered,** and no checker has been given a query of the new panel. The final
version is committed and pushed on its own, and registered by the author with a third party that adds a time stamp,
both before the first checker run on the panel. The design was proposed by Claude Opus 5.6 in the Claude app on 29 December 2026;
this text and the programs were written with Claude Opus 5.6 in Claude Code
([record of AI use](../../../docs/AI_CONTRIBUTIONS.md)).

## Reason

- Studies 5 to 10 use the same 169 queries, so they cannot confirm each other.
- The procedure of the paper (measure the headroom, repair what carries it, compare the fixed orders again,
  test an established tool) has only been applied to the case from which it was derived.
- "Concrete-first is the better order" was found with 256 inputs, where trying every input is at an advantage.

The aim is to apply the procedure to projects that no earlier study has seen, with every step fixed in advance,
and to see whether its verdicts hold.

## What was known

**Times on four hand-made functions.** Measured before this protocol with the code of commit `ff5695a` on a cloud
machine, which is not the environment of the studies: safe queries, median of three runs, angr 9.2.212, Unicorn
2.1.4, Python 3.12. Seconds; "gives up" means no decision.

| Function | Checker | 2^8 | 2^12 | 2^14 | 2^16 |
| --- | --- | ---: | ---: | ---: | ---: |
| Table lookup | concrete (emulated) | 0.02 | 0.22 | 0.88 | 3.56 |
| | symbolic (table reads) | 0.13 | gives up, 0.96 | gives up, 0.95 | gives up, 0.99 |
| Branches | concrete | 0.02 | 0.30 | 1.19 | 4.74 |
| | symbolic | 0.17 | 0.17 | 0.17 | 0.17 |
| Arithmetic | concrete | 0.03 | 0.37 | 1.45 | 5.81 |
| | symbolic | 0.13 | 0.13 | 0.13 | 0.13 |
| Loop | concrete | 0.02 | 0.28 | 1.16 | 4.82 |
| | symbolic | 0.44 | 0.63 | 0.74 | 0.85 |

**Expectations**, any of which may be wrong:

1. At 2^8 concrete-first is still the better order, and its headroom is within the margins.
2. With wider inputs symbolic-first becomes the better order again, for some functions at 2^12 and for all but
   table lookups at 2^14.
3. Headroom reappears with wide inputs and sits mainly on table lookups, because the exact table reads stop at
   1,024 inputs (`table_reads.MAX_INPUTS`).

At 2^16 the concrete checker needs more than the budget of 3 s to prove any of the four functions safe. This
width is therefore descriptive.

**Development data.** The project functions of Studies 4 and 5 whose parameter has at least 16 bits were rebuilt for the four
widths and screened again (`scripts/build_width_panel.py`; three functions read past a table with wide inputs and are left
out). Their earlier results are known, so they are development data here and no evidence. Budget 3 s, two repetitions.
Sessions `width-development-20261229T164329Z`, `width-development-20261229T172521Z`; archive [study11-development](records/study11-development).

| Inputs | Functions, groups | Queries: safe, violation | FU | CU | FX | CX | BINSEC |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| 2^8 | 88, 37 | 68, 75 | 280 / 50.1 | 280 / 24.2 | 280 / 49.9 | 280 / 24.3 | 282 / 23.1 |
| 2^12 | 88, 37 | 65, 79 | 282 / 69.8 | 282 / 69.5 | 281 / 50.9 | 282 / 69.7 | 282 / 29.2 |
| 2^14 | 88, 37 | 65, 80 | 282 / 84.9 | 276 / 212.8 | 284 / 57.3 | 277 / 212.8 | 284 / 30.5 |
| 2^16 | 88, 37 | 51, 81 | 249 / 83.0 | 129 / 486.9 | 260 / 44.2 | 129 / 486.8 | 260 / 24.1 |

Cells: decided trials / charged seconds. No arm made a wrong decision. The arms are defined below.

| Inputs | Headroom before the repair, s per trial [90%] | after the repair |
| --- | --- | --- |
| 2^8 | 0.000 [0.000, 0.000] over CU | 0.000 [0.000, 0.000] over CX |
| 2^12 | 0.095 [0.077, 0.115] over CU | 0.042 [0.020, 0.075] over FX; 0.108 [0.085, 0.132] over CX |
| 2^14 | 0.088 [0.030, 0.164] over FU | 0.034 [0.017, 0.057] over FX |
| 2^16 | 0.061 [0.016, 0.118] over FU | 0.017 [0.012, 0.022] over FX |

- **2^8.** Concrete-first is better, and nothing is left for a choice, as in Study 10. The repaired checker gives the same answers.
- **2^14.** Symbolic-first is better (276 against 282 decided trials, 212.8 against 84.9 s). Queries with a table read carry 72% of
  the headroom, as expected: 12 queries on 8 functions. The symbolic checker gives up on them, or takes about 1 s to find a violation.
- **2^12.** Before the repair both orders are equally good, each on other queries, and the headroom is relevant. After the repair,
  symbolic-first is faster, and the headroom is not decided over FX and still relevant over CX. This speaks against a general rule
  that a repair removes the headroom, and it is why 2^12 stays in the study as a secondary width.
- **After the repair at 2^14**, two functions with many paths carry half of what is left (`berry-be_nextsize`, `linenoise-utf8CharWidth`),
  and about half of it comes from violation queries on which the concrete checker meets a violating input early.
- **2^16.** The concrete checker decides less than half of the trials. After the repair, the headroom is within the margins.
- **The tool.** BINSEC is faster than every order at 2^12, 2^14 and 2^16. At 2^8 no difference from CU is shown.

**Repair chosen on these data.** The shared weakness is the limit of 1,024 inputs. Raising it is no solution, because the exact read
makes one case per input. `src/selective_analysis/address_cases.py` makes one case per address instead: the solver gives the smallest
and the largest address that the read can have on the path, and if the range holds at most 1,024 cells, the value is a case distinction
over these cells. For at most 1,024 inputs the old code runs. The five-arm sessions show no disagreement between any two arms.
The repair saves 0.095 [0.012, 0.201] s per trial over FU at 2^14 and
0.066 [0.008, 0.144] s at 2^12, with 284 and 281 decided trials instead of 282 and 282.

## Questions

| Question | Width | What is decided |
| --- | --- | --- |
| Q1. Does the result of Study 10 hold for new projects? | **2^8 (primary)** | whether CU is faster than FU, and whether its headroom is within the margins |
| Q2. Which order is better with wider inputs? | **2^14 (primary)**; 2^12 secondary, 2^16 descriptive | whether FU is better than CU; the headroom is an estimate with its interval |
| Q3. Does the repair chosen on development data save time? | **2^14 (primary)** | whether FX is better than FU in the same session; the headroom that is left is an estimate with its interval |
| Q4. How do the best orders compare with an established tool? | each width | comparison with BINSEC |

The primary results are B(CU, FU) and rule E at 2^8, and B(FU, CU) and B(FX, FU) at 2^14 (rules below). No correction
for several comparisons is made, and all other values are reported as secondary. The size of the headroom at 2^14 is
secondary, because the panel is too small to decide it (section on the resolution).

## Panel

**Source.** The source packages of Debian 13.8 ("trixie", release file of 21 November 2026) that the archive's own
tags describe as implemented in C and in no other language. The signed release file pins the indices, and the
index pins every source archive by SHA-256, so that anyone can rebuild the list:

| File | SHA-256 |
| --- | --- |
| `Release` | `4a04448a82727a76452dbe2473b50f3d1f9ec5421fe7f3457b2b03b8673b1e8d` |
| `main/source/Sources.xz` | `b449439c113900c8607c1005f7a1ec0704d0f3b7376ba312b2150c79e4e4e06c` |
| `main/binary-amd64/Packages.xz` | `be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412` |

The list has 1,948 packages. The tags cover only a part of the archive, and mature, packaged software is
over-represented; both limit what the panel stands for.

**Exclusion, by program (`scripts/prepare_width_candidates.py`).** A package is left out if its name or its
repository matches one of the 268 projects that an earlier study used, listed or inspected, or if its repository
belongs to one of their 115 owners. This includes the 100 candidates of Study 5, the corpora of the type studies
and the two sealed projects. Packages with more than one or no source archive, or with an archive of more than
5 MB, are left out as well. 1,773 packages remain. A function whose text equals a function of Studies 4 and 5, or
one of an earlier candidate, is rejected.

**Order.** By the SHA-256 of `symbai-study11:` and the package name. Candidates are taken from the start of the
list. The 30 packages at its end (ranks 1744 to 1773) were used to estimate the yield, without running a checker,
and cannot enter the panel.

**Functions.** The rules of Study 5: one integer parameter and an integer result, a freestanding link, two
capacities per function from the largest index of the native run. Translation units are chosen by one rule for all
packages: no unit in a directory for tests, examples, tools or bundled code, none that defines `main`, at most
200 units per package chosen by hash, include directories resolved from the include lines, and an empty `config.h`
if the package has none. Packages are not configured, so functions that need generated headers are lost.

**Widths.** x runs over 0 to 2^w - 1 for w = 8, 12, 14 and 16. The wide panels hold only functions whose parameter
has at least 16 bits, and **the same functions at 2^8, 2^12 and 2^14**, so that the widths can be compared. The
2^16 panel holds those of them that pass at 2^16 as well.

**Screen.** Native run and sanitizer screen of Study 5, separately at every width and over all inputs of that
width. A function must pass at 2^8, 2^12 and 2^14.

**Cap.** At most four functions per package, chosen by the hash rule of Study 5 among the functions that pass.
Functions with a parameter of at least 16 bits are taken first; narrower ones fill the remaining places and enter
the 2^8 panel only. No Juliet file is used.

**Size.** The target is **40 groups with a wide function**, and at least 30 groups and 120 queries at 2^14. If fewer than 30 are reached,
Q2 is descriptive. In the pilot, 17 of 30 packages compiled at least one unit, 5 gave a function that passes at 2^8, and 3 gave one with a
wide parameter (8 functions, 15 queries; wide inputs were not yet screened). Packages are therefore processed in batches of 120 in list
order, and the panel is closed after the first batch with which the target is reached. This decision uses the number of groups only. From
3 of 30, about 400 packages are expected to be needed, with a wide margin (95% interval of the share: 2% to 27%). Each further batch is
recorded in a dated amendment before it is fetched.

**Reported for every width:** the numbers of groups, functions, safe queries and violation queries, and of
functions with both queries, only a safe one and only a violation. With wider inputs more functions reach the
largest capacity of 65,536 and give only a violation query.

**Overlap check.** Before the freeze, a program compares the packages, their repositories and owners, and the
text of all functions with every earlier study, and the freeze fails if it finds one.

## Arms

| Arm | First | Second |
| --- | --- | --- |
| FU | symbolic checker with table reads | emulated concrete checker |
| CU | emulated concrete checker | symbolic checker with table reads |
| FX | symbolic checker with reads by address | emulated concrete checker |
| CX | emulated concrete checker | symbolic checker with reads by address |
| BINSEC | BINSEC 0.11.2 with the settings of the external baseline | none |

OU and OX are the cheaper correct arm of FU and CU, and of FX and CX, per trial and in hindsight. At 2^8 the
repaired checker runs the same code as the old one, so FX and CX are left out there.

**Reference orders, fixed on development data.** Rule: the order that rule B shows to be better; if it shows neither, the order with more
decided trials, then the one with less charged time.

| Pair | 2^8 | 2^12 | 2^14 | 2^16 |
| --- | --- | --- | --- | --- |
| FU and CU | CU | CU | FU | FU |
| FX and CX | as above | FX | FX | FX |

Only the pair FU and CU at 2^12 needs the second part of the rule. **The first part was added after the development results were
known.** Without it the reference of FX and CX at 2^12 would be CX, because FX finished one trial 0.01 s after the budget, although FX
needs 50.9 s against 69.7 s. The change lowers the headroom that is left at 2^12, so it is reported over FX and over CX.

If the other order turns out to be better on the new panel, the reference does not change, and the difference is
reported. **No scheduler is trained.** Only if the headroom after the repair is still relevant at 2^14 is the
learned order fitted again, under a protocol of its own.

## Run

One session, budget 3 s, two repetitions, the second in reversed query order, all combinations of width and arm
rotated over groups and repetitions, a fresh warm worker per group, width and arm of our checkers, inputs read
from memory-backed storage, unknown and late trials charged at the budget. Same machine and environment as Study
10. The references are hashed for the freeze check and parsed only after all trials are collected. A rehearsal on
the development panels may find defects of the programs before the freeze. The formal run is made once. If a
defect is found later, the first run is kept and reported beside any repeated run.

## Scoring and rules

Verified, wrong decision, witness check, charged time, bootstrap over program groups (10,000 resamples, seed 0,
90% intervals) and margins (0.05 s, 0.02) are those of the earlier studies. D_t(a, b) is the time per trial that b
saves over a, and D_v(b, a) the share of trials that b verifies more. R is the reference order of a width and O
the order in hindsight of the same pair of checkers.

| Rule | Condition | Statement allowed |
| --- | --- | --- |
| E | R has no wrong decision, D_t(R, O) wholly inside (-0.05, 0.05), D_v(O, R) wholly inside (-0.02, 0.02) | The headroom is within the margins. |
| M | D_t(R, O) wholly above 0.05, or D_v(O, R) wholly above 0.02 | The headroom is relevant. |
| N | neither | Not decided. This is not "no difference". |
| B(a, b) | a has no wrong decision, D_t(b, a) wholly above 0, D_v(a, b) wholly above -0.02 | Order a is better than order b. |
| T | the better of the two methods has no wrong decision and no unconfirmed violation, B holds between them | Comparison with BINSEC. |

- **Q1** holds if B(CU, FU) and E hold at 2^8 on the full 2^8 panel. The wide subset is reported as well.
- **Q2** is answered by B(FU, CU) at 2^14, or by B(CU, FU) if that holds instead. The headroom over FU is reported with its interval.
- **Q3** is answered by B(FX, FU) at 2^14. The headroom over FX is reported with its interval.
- **E, M and N at 2^12 and 2^14** are applied as well, before and after the repair, and reported as secondary results. N is the expected
  result at 2^14.
- **Q4** is answered by T for the reference order of each width, and for the repaired pair at 2^12 and 2^14.
- **Start of the process.** The start time of every worker is recorded. The totals are also given with one start
  per group and repetition charged to our checkers, because BINSEC starts a process for every query.
- **Intervals of zero width** are reported with the number of groups in which a trial differs and a one-sided 95%
  upper bound for their share (Clopper and Pearson).
- Reported without a rule: the queries that carry the headroom, by kind of function and by safe or violation; the
  reasons for undecided trials; the headroom without functions that give only one query; budgets below 3 s.

## What this size can resolve

Samples of groups were drawn from the development groups and scored with the rules above (1,000 samples, 1,000 resamples each).

| Groups | Headroom at 2^14 before the repair: relevant / not decided / within | after the repair: relevant / not decided / within |
| ---: | --- | --- |
| 30 | 15% / 81% / 5% | 0% / 56% / 44% |
| 40 | 20% / 77% / 4% | 0% / 59% / 41% |
| 80 | 41% / 58% / 1% | 0% / 45% / 56% |
| 120 | 54% / 46% / 1% | 0% / 35% / 65% |
| 200 | 78% / 22% / 0% | 0% / 17% / 83% |

**With 40 groups, the size of the headroom at 2^14 would probably stay undecided**, if the new projects resemble the old ones. Other
questions can be answered with 40 groups: the better order at 2^14 is shown in more than 99% of the samples, and that the repair saves
time in 99%. The headroom depends on a few functions, one project (jsonsl) carries 46% of it here, so these shares are rough.

## What each result allows us to say

| Result | Conclusion |
| --- | --- |
| Q1 holds | The result of Study 10 is confirmed on new projects, for 256 inputs. |
| Q1 does not hold | The statements on concrete-first in the abstract and the conclusion are limited to the panel of Study 5, and the difference is reported. |
| B(FU, CU) at 2^14 | With wide inputs symbolic-first is the better order on new projects. The better order depends on the width. |
| B(CU, FU) at 2^14, or neither | The change of the better order seen on the development data is not confirmed. |
| B(FX, FU) at 2^14 | The repair chosen on development data saves time on new projects, by the estimated amount. |
| B(FX, FU) does not hold | The gain of the repair does not carry over to new projects, and this is stated. |
| Q2: relevant headroom, Q3: within the margins after the repair | The procedure worked on new data: repair before learning. |
| Q2: relevant headroom, Q3: still relevant after the repair | With wider inputs the two checkers complement each other, and learning the order deserves another study. The title "Repair before you learn" needs a qualification. |
| Q2: headroom within the margins | The choice of order has no value with wider inputs either, but the reference order depends on the width. |
| Not decided | Reported as "not decided", never as "no difference". |

Each of these results will be reported, and no setting is changed to keep an earlier conclusion.

## Registration

1. The author approves this protocol; the decisions on size, rule and source are listed below.
2. Panel, programs and screen are completed without starting a checker on the new panel. The overlap check passes.
3. This file is committed and pushed on its own, with the hashes of the panel, the references and all programs.
4. The author uploads the PDF of the protocol and the list of hashes to a third party that adds a time stamp (OSF or
   Zenodo, not yet decided). The link is recorded in a separate file, so that this one keeps its hash.
5. The freeze program checks all hashes. Only then does the run start.

## Decisions of the author, 29 December 2026

1. **Size.** 40 groups. The better order and the time that the repair saves are the decisive results at 2^14, and the
   headroom is an estimate with its interval.
2. **Reference order.** Rule B first, then decided trials and time. This changes one entry of the table, CX to FX at 2^12.
3. **Source.** The Debian packages described above.
4. **Third party.** Not decided yet. The run does not start before the registration.
