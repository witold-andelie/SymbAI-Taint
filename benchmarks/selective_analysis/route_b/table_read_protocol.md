# Table-read protocol (supplementary to Route B v5)

Written 28 December 2026, before the repaired checker was given any v5 query. This is a
**supplementary study** on queries whose earlier results are known. It changes no v5 decision and no
result of the external baseline, the early-stop study or the optimization-level study.

## Reason

Most of the headroom in the early-stop study lies in table lookups. There the frozen symbolic checker
answers `unknown` instead of safe, because it does not trust an address that angr had to resolve, and it
is slow, because angr asks the solver for one address after the other. If the headroom only reflects this
weakness, a repair should remove it. If headroom remains after the repair, the choice of an order has a
value of its own.

**What was known.** If the frozen checker had answered at the moment at which it gives up, the headroom of
the early-stop study would have been 0.032 s per trial [0.011, 0.059] instead of 0.063 s. A repair that
also makes the lookups faster can go below this value. No run of the repaired checker on a v5 query was
used for this expectation.

## Change

`src/selective_analysis/table_reads.py` answers a read whose address depends only on the input before
angr resolves it. The address and the stored value are computed for every input of the domain, and the
result is a case split over the input that is exact on the domain. All other reads keep the frozen
behavior: an address that depends on something else, a conditional read, more than 1,024 inputs, or a
value that is not constant for an input that can reach the read. Limits, budget, path certificate, replay
and fallback to the second checker are unchanged. The frozen modules are not edited.

The change was developed on the 141 development queries of v5 only. The five v5 table functions were
known by name and by code from the earlier analysis, and this is a limit of the study.

**Check before the freeze.** All 141 development queries are run twice with the repaired symbolic checker.
Wherever both decide, its answer must equal that of the frozen symbolic checker and that of the concrete
checker in the recorded early-stop labelling run. Otherwise the study stops.

## Arms, all in one session

| Arm | First | Second |
| --- | --- | --- |
| FE | frozen symbolic checker | concrete checker with early stop |
| FR | repaired symbolic checker | concrete checker with early stop |
| CR | concrete checker with early stop | repaired symbolic checker |
| BINSEC | BINSEC 0.11.2 with the settings of the external baseline | none |

OR is the cheaper correct arm of FR and CR per trial, in hindsight. No learned order is run, because OR
bounds every choice between the two checkers.

## Queries

Three sets, all built before this study and unchanged: the full v5 panel (169 queries, 41 program groups,
project functions at `-O1`), and the project functions of that panel at `-O0` (145 queries) and at `-O2`
(146 queries) from the optimization-level study. **The full v5 panel is the main set.** The other two show
whether its result depends on the level. No query and no program group is added.

## Run

One session. Budget 3 s, two repetitions, the second in reversed query order, the twelve combinations of
set and arm rotated over groups and repetitions, a fresh warm worker per group, set and arm of our
checkers, inputs read from memory-backed storage, unknown and late trials charged at the budget. The
references are hashed for the freeze check and parsed only after all trials are collected. A rehearsal on
the rebuilt v4 panel may find defects of the programs before the freeze; it is not used to choose
settings. The formal run is made once. If a defect is found later, the first run is kept and reported
beside any repeated run.

## Scoring and reading rules, fixed now

Verified, wrong decision, witness check, charged time, bootstrap (program groups, 10,000 resamples, seed
0, 90% intervals) and margins (0.05 s, 0.02) are those of the earlier studies. The rules are applied per
set.

| Rule | Condition | Statement allowed |
| --- | --- | --- |
| H1 | FR has no wrong decision, D_t(FR, OR) wholly inside (-0.05, 0.05), D_v(OR, FR) wholly inside (-0.02, 0.02) | With the repaired checker, symbolic-first is equivalent to the best order in hindsight within the margins. |
| H2 | D_t(FR, OR) wholly above 0.05, or D_v(OR, FR) wholly above 0.02 | A choice of order has material headroom after the repair. |
| H3 | neither | Neither is shown. |
| R | FR has no wrong decision, D_t(FE, FR) wholly above 0, D_v(FR, FE) wholly above -0.02 | The repair makes the fixed order faster and loses no more verified trials than the margin. |
| A | BINSEC has no wrong decision and no unconfirmed violation, D_t(FR, BINSEC) wholly above 0, D_v(BINSEC, FR) wholly above -0.02 | BINSEC is still faster than the repaired fixed order and loses no more verified trials than the margin. |

- If CR is the better fixed order in a set (more verified trials, then less charged time), the contrasts
  against CR are reported as well.
- Reported without a rule: the queries that carry the remaining headroom, every query on which the
  verdicts of FE and FR differ, and the number of trials with an exact table read. The frozen
  concrete-first order is not run again, so the headroom before the repair is quoted from the earlier
  sessions and marked as such.
- The three sets hold the same functions and are not independent samples. No correction for several
  comparisons is made.
