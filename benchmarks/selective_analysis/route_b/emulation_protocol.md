# Emulation protocol (supplementary to Route B v5)

Written 29 December 2026, before the emulated checker was given any v5 query. This is a **supplementary
study** on queries whose earlier results are known. It changes no v5 decision and no result of the external
baseline, the early-stop, the optimization-level or the table-read study. Unlike the protocols of those four
studies, this one is committed and pushed on its own before the run.

## Reason

The earlier studies conclude that symbolic-first is the better fixed order and, after two repairs, as good
as the best order in hindsight. The concrete checker in them executes every input in angr, block by block in
Python, and needs about 1.4 s for 256 inputs. An outside reviewer pointed out that the order may be better
only because this checker is slow. A native program tries 65,536 inputs of the same functions in a few
hundredths of a second. This study replaces the execution engine of the concrete checker and measures again.

**What was known.** The recorded times of the table-read study allow an extrapolation for the 306 of its 338
trials that the concrete checker decides alone: the repaired symbolic-first order needs 25.5 s on them,
BINSEC 12.6 s, and a concrete checker that is 10, 20 or 50 times faster would need 27.4, 13.7 or 5.5 s. **It
is therefore expected that concrete-first becomes the better fixed order.** On the 141 development queries
the new checker decides every trial that the old one decides, with a median ratio of the times of 29. There,
concrete-first decided 266 of 282 trials in 62 s and symbolic-first 251 in 173 s. The best order in hindsight
would have saved 0.038 s per trial over concrete-first, most of it on two queries with 65,536 inputs or
more. The v5 queries have 256 inputs. No run of the new checker on a v5 query was used for this expectation.

## Change

`src/selective_analysis/emulated_enumeration.py` runs the function in the CPU emulator Unicorn 2.1.4. The
meaning of an answer stays that of the concrete checker with early stop: inputs in ascending order, only the
first visit of the write counts, at most 128 instructions per input, violation at the first write outside the
object, and safe only if every input reaches the write inside it. A return, a system call, code outside the
initialized code, an access to unmapped memory and an instruction whose result depends on the machine leave
the input undecided. The frozen modules are not edited.

Two properties of angr are lost with an emulator and are replaced as follows.

- **Values that nobody has written.** angr treats them as unknown. The emulator runs every input three times,
  with all such registers, flags and bytes set to zero, to one bits and to a pattern that is positive at every
  operand width. If the path or the write address differs, the input is undecided. This is a test and not a
  proof: a dependence that shows for none of the three contents is missed.
- **A fresh state for every input.** Every write to memory is recorded and undone before the next input.

One difference is known. Bytes of a page behind the end of a segment are zero in angr and count as unwritten
here, so the new checker is the more conservative one. The symbolic checker is the one with exact table reads
from the table-read study. Unicorn is loaded from a separate folder after angr, so that angr is unchanged.

**Check before the freeze.** The unit tests compare the new checker with the old one on hand-made functions,
among them one for each rule above. All 141 development queries are run twice with the new checker alone.
Wherever it and an earlier checker both decide, the answers must be equal: the frozen symbolic checker, the
symbolic checker with table reads, and the angr version of the concrete checker, as recorded. Otherwise the
study stops.

## Arms, all in one session

| Arm | First | Second |
| --- | --- | --- |
| FR | symbolic checker with table reads | concrete checker in angr with early stop |
| FU | symbolic checker with table reads | emulated concrete checker |
| CU | emulated concrete checker | symbolic checker with table reads |
| BINSEC | BINSEC 0.11.2 with the settings of the external baseline | none |

OU is the cheaper correct arm of FU and CU per trial, in hindsight. FR is the arm of the same name in the
table-read study.

**Reference order.** The headroom is measured against one fixed order that was chosen on the development
queries only: more decided trials, then less charged time. **This is CU.** The same values against FU are
reported as well. If FU turns out to be the better order on a v5 set, the reference does not change, and the
difference is reported.

## Queries

The three sets of the table-read study, unchanged: the full v5 panel (169 queries, 41 program groups), and the
project functions of that panel at `-O0` (145 queries) and at `-O2` (146 queries). **The full v5 panel is the
main set.** No query and no program group is added.

## Run

As in the table-read study: one session, budget 3 s, two repetitions, the second in reversed query order, the
twelve combinations of set and arm rotated over groups and repetitions, a fresh warm worker per group, set and
arm of our checkers, inputs read from memory-backed storage, unknown and late trials charged at the budget.
The references are hashed for the freeze check and parsed only after all trials are collected. A rehearsal on
the rebuilt v4 panel may find defects of the programs before the freeze; it is not used to choose settings.
The formal run is made once. If a defect is found later, the first run is kept and reported beside any
repeated run.

## Scoring and reading rules, fixed now

Verified, wrong decision, witness check, charged time, bootstrap (program groups, 10,000 resamples, seed 0,
90% intervals) and margins (0.05 s, 0.02) are those of the earlier studies. The rules are applied per set.

| Rule | Condition | Statement allowed |
| --- | --- | --- |
| H1 | CU has no wrong decision, D_t(CU, OU) wholly inside (-0.05, 0.05), D_v(OU, CU) wholly inside (-0.02, 0.02) | With both checkers improved, concrete-first is equivalent to the best order in hindsight within the margins. |
| H2 | D_t(CU, OU) wholly above 0.05, or D_v(OU, CU) wholly above 0.02 | A choice of order has material headroom after the change. |
| H3 | neither | Neither is shown. |
| S | CU has no wrong decision, D_t(FR, CU) wholly above 0, D_v(CU, FR) wholly above -0.02 | Changing the execution engine makes the best order faster and loses no more verified trials than the margin. |
| A | BINSEC has no wrong decision and no unconfirmed violation, D_t(CU, BINSEC) wholly above 0, D_v(BINSEC, CU) wholly above -0.02 | BINSEC is still faster than the best order of our checkers. |
| B | CU has no wrong decision, D_t(CU, BINSEC) wholly below 0, D_v(BINSEC, CU) wholly below 0.02 | On inputs of this size, the best order of our checkers is faster than BINSEC. |

How the results change the conclusions of the paper:

| Result on the main set | Conclusion |
| --- | --- |
| H1 holds, and CU verifies at least as many trials as FU in less time | The better order depended on the implementation of the concrete checker, and the statements that symbolic-first is best are withdrawn. The choice between the orders is still worth almost nothing, and changing either checker gained more than any choice. |
| H2 holds | The checkers complement each other once both are improved. The question for the learned order is opened again: the learned order is fitted to the new times on the development queries and compared under a protocol of its own. |
| FU is the better order | The earlier conclusion does not depend on the speed of the concrete checker. |

Each of these results will be reported, and no setting is changed to keep the earlier conclusion.

- **The time margin.** With a fast first checker, the margin of 0.05 s can exceed the mean time of an order.
  Equivalence is then a statement about absolute time. The headroom is therefore also reported as a share of
  the time of the reference order.
- **Intervals of zero width.** If no group has a further verified trial in hindsight, every resample gives
  zero, and the interval says nothing about groups that were not sampled. The number of such groups is
  reported with a one-sided 95% upper bound for their share (Clopper and Pearson).
- **What the comparison with BINSEC can show.** The tools start a process for every query and our checkers do
  not, which favors ours. The mean start time of a worker is reported. Rule B is a statement about 256
  inputs, on which trying all of them is a strong baseline, and not about methods.
- Reported without a rule: the queries that carry the headroom, the trials that the second checker decides,
  the reasons for undecided trials, and the headroom without the functions that contribute only one query.
- The three sets hold the same functions and are not independent samples. No correction for several
  comparisons is made.

