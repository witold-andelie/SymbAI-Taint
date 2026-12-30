# Width protocol (Study 11): new projects and wider inputs

**Status: final text of 30 December 2026, for registration.** The panel is complete. Rules and conclusions were revised after the panel
was built (decision 6 at the end). **No checker has been given a query of the new
panel:** its functions were compiled, run natively and screened with sanitizers, and one static feature was counted. This version is
committed and pushed on its own, and registered by the author with a third party that adds a time stamp, both before the first
checker run on the panel. The design was proposed by Claude Opus 5.6 in the Claude app on 29 December 2026;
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
| 2^12 | 0.095 [0.077, 0.115] over CU; 0.096 [0.037, 0.172] over FU | 0.042 [0.020, 0.075] over FX; 0.108 [0.085, 0.132] over CX |
| 2^14 | 0.088 [0.030, 0.164] over FU | 0.034 [0.017, 0.057] over FX |
| 2^16 | 0.061 [0.016, 0.118] over FU | 0.017 [0.012, 0.022] over FX |

- **2^8.** Concrete-first is better, and nothing is left for a choice, as in Study 10. The repaired checker gives the same answers.
- **2^14.** Symbolic-first is better (276 against 282 decided trials, 212.8 against 84.9 s). Queries with a table read carry 72% of
  the headroom, as expected: 12 queries on 8 functions. The symbolic checker gives up on them, or takes about 1 s to find a violation.
- **2^12.** Before the repair both orders are equally good, each on other queries. The headroom is relevant over CU and not decided over FU.
  After the repair, symbolic-first is faster, and the headroom is not decided over FX and still relevant over CX. This speaks against a
  general rule that a repair removes the headroom, and it is why 2^12 stays in the study.
- **After the repair at 2^14**, two functions with many paths carry half of what is left (`berry-be_nextsize`, `linenoise-utf8CharWidth`),
  and about half of it comes from violation queries on which the concrete checker meets a violating input early.
- **2^16.** The concrete checker decides less than half of the trials. After the repair, the headroom is within the margins.
- **The tool.** BINSEC is faster than every order at 2^12, 2^14 and 2^16. At 2^8 no difference from CU is shown. This leaves out the
  start of our workers, about 1.2 s each. At 2^8 the 74 starts of CU take 87 s, more than its 24.2 s for all queries.

**Repair chosen on these data.** The shared weakness is the limit of 1,024 inputs. Raising it is no solution, because the exact read
makes one case per input. `src/selective_analysis/address_cases.py` makes one case per address instead: the solver gives the smallest
and the largest address that the read can have on the path, and if the range holds at most 1,024 cells, the value is a case distinction
over these cells. For at most 1,024 inputs the old code runs. The five-arm sessions show no disagreement between any two arms.
The repair saves 0.095 [0.012, 0.201] s per trial over FU at 2^14 and
0.066 [0.008, 0.144] s at 2^12, with 284 and 281 decided trials instead of 282 and 282. Without the project that gains most (jsonsl),
the saving at 2^14 is 0.041 [0.004, 0.091] s.

- **Effect of the repair on the headroom.** The headroom over symbolic-first is lower after the repair, by 0.054 s [0.005, 0.127] at 2^12,
  0.054 s [0.003, 0.128] at 2^14 and 0.044 s [0.002, 0.098] at 2^16.
- **Repair against choice.** The paper states for 256 inputs that two of three improvements each gained more than any choice of order could.
  On the development data this does not hold for the new repair at 2^12: a perfect choice between the unrepaired checkers (OU, 42.0 s) is
  faster than the repaired fixed order (FX, 50.9 s), by 0.031 s [0.002, 0.066] per trial. No difference is shown at 2^14 (59.4 and 57.3 s;
  0.007 s [-0.041, 0.063] in favor of FX) or at 2^16 (66.9 and 44.2 s; 0.086 s [-0.013, 0.208] in favor of FX).

## Questions

| Question | Width | What is decided |
| --- | --- | --- |
| Q1. Does the result of Study 10 hold for new projects? | **2^8 (primary)** | whether CU is faster than FU, and whether its headroom is within the margins |
| Q2a. Which order is better with wider inputs? | **2^14 (primary)**; 2^12 secondary, 2^16 descriptive | whether FU is better than CU; the headroom at 2^14 is an estimate with its interval |
| Q2b. Does headroom come back with wider inputs? | **2^12, before the repair (primary)** | whether the headroom is relevant over both fixed orders |
| Q3. Does the repair chosen on development data save time? | **2^14 (primary)**, if the panel has at least three groups with a table function | whether FX is better than FU in the same session; the headroom that is left is an estimate with its interval |
| Q4. How do the orders compare with an established tool? | each width, secondary | comparison with BINSEC, without and with the start of our workers |

The primary results are B(CU, FU) and rule E at 2^8, B(FU, CU) and B(FX, FU) at 2^14, and rules E and M over CU and over FU at 2^12
before the repair (rules below). No correction for several comparisons is made, and all other values are reported as
secondary. The size of the headroom at 2^14 is secondary, because the panel is too small to decide it (section on the
resolution). The headroom at 2^12 is primary because it is the least favorable one for the claim that repairs leave nothing to choose.
It may well stay undecided too.

**Table function.** A function of the panel at 2^14 whose code loads from memory at an address in a register other than
the stack pointer (`other_load_count` of `structural_features.py` above 0). The number of groups with such a function
is counted by the freeze program, before a checker runs. On the development panel the rule finds 6 groups, among them 5
of the 6 in which the repaired checker read a table and 3 of the 4 in which it saved more than 0.5 s. **On the new panel it finds 10
groups** (aircrack-ng, cgdb, darkplaces, deutex, goaccess, libcaca, libdebian-installer, libonig, libshout, tayga), so Q3 is primary.
The threshold of three was set before the panel existed.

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

**Functions.** The rules of Study 5: one parameter and an integer result, a freestanding link, two capacities per
function from the largest index of the native run. The parameter is an integer, or a string that gets the single
character x, as for 7 of the 97 functions of Study 5; string functions enter the 2^8 panel only. Translation units are chosen by one rule for all
packages: no unit in a directory for tests, examples, tools or bundled code, none that defines `main`, at most
200 units per package chosen by hash, include directories resolved from the include lines, and an empty `config.h`
if the package has none. Packages are not configured, so functions that need generated headers are lost. So are
packages with a source file that is not valid UTF-8, which the extraction of Study 5 cannot read (22 of the 360 packages, 9 of
them in the first batch), and 9 packages whose inventory build has no debug information. The first loss was noticed after the first
batch and left as it is, so that one procedure holds for all batches.

**Widths.** x runs over 0 to 2^w - 1 for w = 8, 12, 14 and 16. The wide panels hold only functions whose parameter
has at least 16 bits, and **the same functions at 2^8, 2^12 and 2^14**, so that the widths can be compared. The
2^16 panel holds those of them that pass at 2^16 as well.

**Screen.** Native run and sanitizer screen of Study 5, separately at every width and over all inputs of that
width. A function with a parameter of at least 16 bits must pass at 2^8, 2^12 and 2^14, or it is left out at every width;
the others need to pass at 2^8. A function whose native run fails or does not end is left out.

**Cap.** At most four functions per package, chosen by the hash rule of Study 5 among the functions that pass.
Functions with a parameter of at least 16 bits are taken first; narrower ones fill the remaining places and enter
the 2^8 panel only. No Juliet file is used.

**Size.** The target is **40 groups with a wide function**, and at least 30 groups and 120 queries at 2^14. If fewer than 30 are reached,
Q2a, Q2b and Q3 are descriptive. In the pilot, 17 of 30 packages compiled at least one unit, 5 gave a function that passes at 2^8, and 3 gave one with a
wide parameter (8 functions, 15 queries; wide inputs were not yet screened). Packages are therefore processed in batches of 120 in list
order, and the panel is closed after the first batch with which the target is reached. This decision uses the number of groups only. From
3 of 30, about 400 packages are expected to be needed, with a wide margin (95% interval of the share: 2% to 27%). Each batch is
recorded in the table below before it is fetched.

**Batches.** The list (`candidates.json`, SHA-256 `dbd564bab43f1e4b0a9e76df94de99cf5e4b32fdd4786dcdfa3167afb64dc1b8`) was made with the
program of commit `96fbd9d` before the first batch. Each row was written before the batch was fetched, the last column after its screen.
The rows are a local record that was not committed before the fetch.

| Batch | Ranks | Recorded | Groups with a wide function so far |
| ---: | --- | --- | --- |
| 1 | 1 to 120 | 2026-12-29 19:42 UTC | 14 |
| 2 | 121 to 240 | 2026-12-29 20:58 UTC | 27 |
| 3 | 241 to 360 | 2026-12-29 21:45 UTC | 45 |

The target was reached with batch 3, and the panel is closed.

**The panel.** The 360 packages gave 256 functions that were built at 2^8. Of these, 16 failed the screen at 2^8, 4 have the text of a
function of an earlier study, 114 are beyond the cap of four, and 122 are in the panel. No function failed at 2^12 or 2^14, and one failed at 2^16.

| Inputs | Groups | Functions | Queries | Safe, violation | Functions with both, only a safe, only a violation query |
| --- | ---: | ---: | ---: | --- | --- |
| 2^8 | 51 | 122 | 207 | 98, 109 | 85, 13, 24 |
| 2^12 | 45 | 95 | 164 | 78, 86 | 69, 9, 17 |
| 2^14 | 45 | 95 | 163 | 77, 86 | 68, 9, 18 |
| 2^16 | 45 | 94 | 159 | 74, 85 | 65, 9, 20 |

Packages with a wide function: aircrack-ng, bluez, cgdb, d52, daligner, darkplaces, dealer, deutex, didiwiki, dvdauthor,
dwarfutils, fdupes, gnome-keyring, goaccess, hatari, htslib, ipmitool, jbig2dec, kexec-tools, libcaca, libdebian-installer,
libdebug, libminc, libonig, libpcap, libshout, libsndfile, mimalloc, mlt, moc, mpv, mtd-utils, nanomsg, nas, phylip, scanmem,
scute, sg3-utils, sgt-puzzles, tayga, varnish, weechat, wmweather_, xmorph, yasm. Only in the 2^8 panel: discover, distcc,
eukleides, fetchmail, gramophone2, hexer.

| Inputs | SHA-256 of `panel.json` | SHA-256 of `offline-references.json` |
| --- | --- | --- |
| 2^8 | `1d06eef7b97b670693eafb300d6c12033791ed74d15d0c9775ba78212ae7ea51` | `f068e15172eb4324edfb75469a61158a16d1ae65dfd9d22d8be136c7c62d9fc4` |
| 2^12 | `396b378e0915795a208954846398bfbabfe2707a91a8b198a7264db30e350a4d` | `cba2b520d0899fc76f4f8bb059f0e824d2480453dbe0825b41b347eb751383be` |
| 2^14 | `fcaf7f49ba42b9242e252bf6eab064f3a1ed7b4e38cfbf38815bfa154b97bd39` | `9336ec89337aa7c5734c8ddc3aa759eaac3f4b65e723faac82fe031a378a7156` |
| 2^16 | `e1021967bca85dcafea43f9928b33b12eecd9ce18f90d4eb87ef42bb5be34b39` | `79f5af73c6749d59e45f24215122ca04d6198099c642ca0982c063275e5cdbeb` |

With wider inputs more functions reach the largest capacity of 65,536 and give only a violation query.

**Overlap check.** Before the freeze, a program compares the packages, their repositories and owners, and the
text of all functions with every earlier study, and the freeze fails if it finds one. On this panel it found none (3,987 earlier source
files, 268 projects; report SHA-256 `0248a6e0c1b12aaa6dabe328dad1b980cd28e889367a7d80bc2a4cf0d0b4d1f3`), and no two packages of the panel have the same repository owner.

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
reported. **No scheduler is trained.** Only if the headroom after the repair is still relevant over FX and
CX at 2^14 is the learned order fitted again, under a protocol of its own.

## Run

One session, budget 3 s, two repetitions, the second in reversed query order, all combinations of width and arm
rotated over groups and repetitions, a fresh warm worker per group, width and arm of our checkers, inputs read
from memory-backed storage, unknown and late trials charged at the budget. Same machine and environment as Study
10. The references are hashed for the freeze check and parsed only after all trials are collected. A rehearsal on
the development panels may find defects of the programs before the freeze. The formal run is made once. If a
defect is found later, the first run is kept and reported beside any repeated run.

**Interruption.** If the session is stopped from outside, for example because the machine runs out of memory, before all trials are
collected, its records are kept, the references stay unread, and the session starts again from the beginning with the
same freeze. The interruption is reported. A rehearsal on the development panels on 29 December 2026 was stopped in this way in the
second repetition. Its 3,289 records contain no answer that contradicts an earlier one; in 9 cases one of the two sessions was
undecided, always close to the budget. The scoring was then tested on the finished development sessions.

## Scoring and rules

Verified, wrong decision, witness check, charged time, bootstrap over program groups (10,000 resamples, seed 0,
90% intervals) and margins (0.05 s, 0.02) are those of the earlier studies. D_t(a, b) is the time per trial that b
saves over a, and D_v(b, a) the share of trials that b verifies more. O is the order in hindsight of a pair of checkers. R is the
reference order of the width, or the other order of the pair where the rules ask for both.

| Rule | Condition | Statement allowed |
| --- | --- | --- |
| E | R has no wrong decision, D_t(R, O) wholly inside (-0.05, 0.05), D_v(O, R) wholly inside (-0.02, 0.02) | The headroom is within the margins. |
| M | D_t(R, O) wholly above 0.05, or D_v(O, R) wholly above 0.02 | The headroom is relevant. |
| N | neither | Not decided. This is not "no difference". |
| B(a, b) | a has no wrong decision, D_t(b, a) wholly above 0, D_v(a, b) wholly above -0.02 | Order a is better than order b. |
| H | FU and FX have no wrong decision, D_t(FU, OU) - D_t(FX, OX), computed per trial, wholly above 0 | The repair lowers the headroom of the symbolic-first order. |
| C+ | FX has no wrong decision, D_t(OU, FX) wholly above 0, D_v(FX, OU) wholly above -0.02 | The repair alone gains more than a perfect choice between the unrepaired checkers. |
| C- | D_t(OU, FX) wholly below 0 | A perfect choice between the unrepaired checkers gains more than the repair. |
| T(a, b) | B(a, b) holds, and a has no unconfirmed violation; a or b is BINSEC | a is better than b. |

- **Q1** holds if B(CU, FU) and E hold at 2^8 on the full 2^8 panel. The wide subset is reported as well.
- **Q2a** is answered by B(FU, CU) at 2^14, or by B(CU, FU) if that holds instead. The headroom over FU is reported with its interval.
- **Q2b** is answered at 2^12 by the rules for O against CU **and** for O against FU. A choice is only worth something if it saves time
  over the better fixed order, so the answer needs both:
  - M over both orders: the headroom is relevant.
  - E over at least one order: the headroom is within the margins, since that fixed order leaves nothing relevant to gain. This takes
    precedence if M holds over the other order.
  - Otherwise: not decided. Both values are reported. If M holds over one order only, this shows that this order is not close to the best
    choice. It does not show that a choice is needed, because the other fixed order may recover the time.
- **Q3** is answered by B(FX, FU) at 2^14 if at least three groups have a table function. With fewer, a resample of the groups often
  contains none of them, and the interval reaches zero whatever the repair does. Q3 then counts as not answerable with this panel,
  which says nothing about the repair, and the values are descriptive. The headroom over FX is reported with its interval. D_t(FU, FX) is
  also reported without the group that gains most, and with the number of groups that gain more than 0.5 s in all their trials together.
- **The headroom before the repair at 2^14 and after it at 2^12 and 2^14** is secondary and answered over both orders of the pair, like Q2b.
- **H and C** are secondary at 2^12 and 2^14. C is reported in the text of the paper whatever its direction. At 2^16 everything is
  descriptive.
- **Q4.** T is applied twice, without and with the start of our workers. For the second version, one start per group and repetition is spread
  over the trials of the group. BINSEC starts a process for every query, and its time includes this. A statement in favor of one of our orders
  needs T in both versions and is made for the reference orders only. A statement in favor of BINSEC needs T without the starts,
  because that version favors our checkers, and against every order of the width.
- **Wrong decisions.** If an arm makes a wrong decision, it is reported first, and no statement in favor of this arm is made at that width.
  A headroom over this arm is given with the number of these trials.
- **Intervals of zero width** are reported with the number of groups in which a trial differs and a one-sided 95%
  upper bound for their share (Clopper and Pearson).
- Reported without a rule: the queries that carry the headroom, by kind of function and by safe or violation; the
  reasons for undecided trials; the headroom without functions that give only one query; budgets below 3 s; the headroom as a share of the
  time of the reference order; the totals with the starts of our workers.

## What this size can resolve

Samples of groups were drawn from the development groups and scored with the rules above (1,000 samples, 1,000 resamples each).

| Groups | Headroom at 2^14 before the repair: relevant / not decided / within | after the repair: relevant / not decided / within |
| ---: | --- | --- |
| 30 | 15% / 81% / 5% | 0% / 56% / 44% |
| 40 | 20% / 77% / 4% | 0% / 59% / 41% |
| 80 | 41% / 58% / 1% | 0% / 45% / 56% |
| 120 | 54% / 46% / 1% | 0% / 35% / 65% |
| 200 | 78% / 22% / 0% | 0% / 17% / 83% |

**With 40 groups, the size of the headroom at 2^14 would probably stay undecided**, if the new projects resemble the old ones. For the
revised rules, 1,000 samples of 45 groups, the size of the panel, give these shares (rounded). The rules were applied by the program of the study.

| Question | 2^8 | 2^12 | 2^14 | 2^16 |
| --- | --- | --- | --- | --- |
| Q1 holds | 100% | | | |
| Q2a, FU better than CU | | | 100% | |
| Q2b and headroom before the repair: relevant / not decided / within | | 32% / 65% / 3% | 21% / 75% / 4% | 6% / 84% / 10% |
| Q3, the repair saves time | | | 99%, but see below | |
| Q4: BINSEC / no statement / our order | 5% / 96% / 0% | 71% / 30% / 0% | 73% / 27% / 0% | 67% / 33% / 0% |
| H holds | | 82% | 97% | 95% |
| Headroom after the repair: relevant / not decided / within | | 0% / 70% / 29% | 0% / 57% / 43% | 0% / 0% / 100% |
| Repair against choice: C+ / neither / C- | | 0% / 37% / 63% | 6% / 86% / 9% | 44% / 53% / 3% |

- **Q2b will probably stay undecided.** On the development data the headroom at 2^12 is 0.095 s [0.077, 0.115] over CU and 0.096 s
  [0.037, 0.172] over FU. The first can be confirmed, the second probably not, and the answer needs both.
- **Repair against choice.** At 2^12 the likely result is the one against the repair.
- **Q3.** Only 4 of the 37 development groups gain more than 0.5 s from the repair, and one project (jsonsl) carries 58% of the gain. The
  99% assume the same share of such groups in the new panel. The condition of three groups is necessary and not sufficient.
- **The study cannot show that the repair removes the headroom of wide inputs.** This stays an estimate.

## What each result allows us to say

Exactly one row holds for every question and width. The program of the study finds it, and a test checks this for 20,000 random
combinations of intervals. The rows "In addition" can hold beside the others.

| Question | Result | Conclusion |
| --- | --- | --- |
| Q1 | Q1 holds | The result of Study 10 is confirmed on new projects, for 256 inputs. |
| Q1 | Q1 does not hold | The statements on concrete-first in the abstract and the conclusion are limited to the panel of Study 5, and the difference is reported. |
| Q2a | B(FU, CU) at 2^14, and B(CU, FU) at 2^8 on the same functions | With 16,384 inputs symbolic-first is the better order on new projects. The better order depends on the width. |
| Q2a | B(FU, CU) at 2^14 only | With 16,384 inputs symbolic-first is the better order on new projects. A change with the width is not shown. |
| Q2a | B(CU, FU) at 2^14, or neither | The change of the better order seen on the development data is not confirmed. |
| Q2b | M over CU and FU | With 4,096 inputs, a choice between the two checkers has relevant headroom on new projects, before the repair. |
| Q2b | E over CU or over FU | With 4,096 inputs, one fixed order is within the margins of the best choice. |
| Q2b | any other result | It is not decided whether a choice has relevant headroom over the better fixed order. |
| Q3 | B(FX, FU) at 2^14 | The repair chosen on development data saves time on new projects. The number of groups that gain is reported. |
| Q3 | B(FX, FU) does not hold, with three or more such groups | It is not shown that the repair saves time on new projects. If B(FU, FX) holds instead, the repair costs time. In both cases, the gain of the repair does not count as confirmed. |
| Q3 | Fewer than three groups with a table function | Q3 is not answerable with this panel. |
| Q4 | T for BINSEC against every order | At this width, BINSEC is faster than the best order of our checkers. The results on the order hold for this pair of checkers and not for the best available tool. |
| Q4 | T for a reference order, in both versions | At this width, the order is faster than BINSEC on functions of this size. |
| Q4 | any other result | No statement on which is faster. |
| Effect of the repair on the headroom | H holds | At this width, the repair lowered the headroom of the symbolic-first order by the estimated amount. |
| Effect of the repair on the headroom | H does not hold | It is not shown that the repair lowers the headroom at this width. |
| Headroom after the repair | M over FX and CX | The two checkers still complement each other at this width, and learning the order deserves another study. The title needs a qualification. |
| Headroom after the repair | E over FX or over CX | After the repair, one fixed order is within the margins of the best choice at this width. |
| Headroom after the repair | any other result | It is not decided whether a relevant headroom is left at this width. |
| Repair against choice | C+ | At this width, repairing a checker gained more than any choice could. |
| Repair against choice | C- | At this width, a perfect choice would have gained more than the repair. The statement in the abstract is limited to 256 inputs, and the title is qualified. |
| Repair against choice | neither | The statement in the abstract stays limited to 256 inputs. |
| In addition | M over FU and CU before the repair, H holds, and E over FX after it | At this width, the repair chosen on development data brought a relevant headroom within the margins. This is a secondary result. |
| In addition | E over CU or over FU at 2^12 and at 2^14, before the repair | At both widths, one fixed order is within the margins (0.05 s per trial, 0.02 of the trials) of the best choice. The headroom is also given as a share of the time of that order. |

- The rows of Q2b also hold for the headroom before the repair at 2^14 and 2^16, with the number of inputs of that width.
- Each width is stated on its own. A result at one width is not carried over to another one.
- "Not decided" is reported in these words, never as "no difference".

Each of these results will be reported, and no setting is changed to keep an earlier conclusion.

## Registration

1. The author approves this text before it is committed. The decisions on size, rule and source are listed below.
2. Panel, programs and screen are completed without starting a checker on the new panel. The overlap check passes. Done.
3. The programs are committed first. Then this file is committed and pushed on its own.
4. The freeze program writes `freeze.json` with the hashes of this file, all programs, all panel files with the references, and the files of
   BINSEC.
5. The author uploads the PDF of this protocol and `freeze.json` to a third party that adds a time stamp, OSF or Zenodo. The link, the time
   stamp and both hashes are recorded in a separate file, so that this one keeps its hash.
6. The run starts only if every hash agrees with the freeze and the record of the registration is complete. The program checks both.

## Decisions of the author, 29 and 30 December 2026

1. **Size.** 40 groups. The better order and the time that the repair saves are the decisive results at 2^14, and the
   headroom is an estimate with its interval.
2. **Reference order.** Rule B first, then decided trials and time. This changes one entry of the table, CX to FX at 2^12.
3. **Source.** The Debian packages described above.
4. **Primary results.** The headroom at 2^12 before the repair is a primary result, and Q3 needs at least three groups with a table
   function. Both were proposed after a review of this draft with Claude Opus 5.6 in Claude Code, before the panel existed.
5. **Third party.** OSF or Zenodo, chosen by the author at the registration. The run does not start before it.
6. **Rules and conclusions, 30 December 2026.** These were changed **after the panel was built and before any checker ran on it**: the answer to
   Q2b, rules H, C+ and C-, the two versions of T, the row on wrong decisions, and the table of conclusions. The sentence "The procedure
   worked on new data" was removed, because it needed only one of two widths and could follow from a change of the reference order. The basis
   was a review of the final text by Claude Opus 5.6 in the Claude app, and the development data. The numbers of the review were computed again
   first. Claude Opus 5.6 in Claude Code added that BINSEC has to beat every order of a width, that the rows of Q2b also serve the other
   widths, and the shares for 45 groups. Panel, arms, reference orders, margins, budget and exclusions did not change.
