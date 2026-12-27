# Compile-level protocol (supplementary to Route B v5)

Written 27 December 2026, while the early-stop study was running and before any of its results on the
v5 panel had been read. No checker had been given a function of the v5 panel at another optimization
level. This is a **supplementary study**: the v5 results were known. It changes no v5 decision.

## Question

All project functions of the v5 panel were compiled with `-O1`. Do the small headroom of a choice
between the two checkers, and the advantage of BINSEC over the fixed order, depend on that level?

This tests sensitivity to one compiler setting on the same functions. It says nothing about larger
programs, several inputs, other compilers or other architectures. **No program group is added.** New
groups would be justified by new kinds of functions, not by a narrower interval.

## Queries

- The 160 queries of the 97 project functions of the frozen v5 panel, with their capacities. The nine
  Juliet queries are left out: they were already compiled with `-O0`, because the optimizer can remove
  the write that is asked about.
- Each is compiled from its archived adapter with the archived flags, and only `-O1` is replaced by
  `-O0` or `-O2`.
- **Control of the build.** The same procedure with `-O1` must reproduce every frozen binary byte for
  byte. Otherwise the study stops.
- **Control of the reference.** The native run at the new level must give the same 256 indices as the
  archived reference. A function that differs is left out at every level and reported.
- A query that cannot be converted at a level, for example because the optimizer duplicated the write,
  is left out at that level and listed with the reason. No repair is made for single functions.
- The number of binaries that are identical to the `-O1` binary is reported per level.

## Arms

FE (symbolic first) and CE (concrete first), both with the concrete checker that stops at the first
violation, and BINSEC 0.11.2 with the settings of the external baseline. OE is the cheaper correct arm
of FE and CE per trial, in hindsight. CBMC is not run, because it reads the source, which does not
change. No learned order is run: its model was fitted on `-O1` code, and OE bounds every choice.

## Run

One session holds all three levels, so that levels are compared under one machine state. Budget 3 s,
two repetitions, the second in reversed query order, the nine combinations of level and arm rotated
over groups and repetitions, a fresh warm worker per group, level and arm of our checkers, inputs read
from memory-backed storage, unknown and late trials charged at the budget. References are hashed for
the freeze check and parsed only after all trials are collected. A rehearsal on the v4 development
panel may find defects of the programs before the freeze; it is not used to choose settings.

## Scoring and reading rules, fixed now

Verified, wrong decision, witness check, charged time, bootstrap (program groups, 10,000 resamples,
seed 0, 90% intervals) and margins (0.05 s, 0.02) are those of the early-stop and external protocols.
Rules are applied per level to all queries built at that level.

| Rule | Condition at one level | Statement allowed |
| --- | --- | --- |
| H1 | FE has no wrong decision, D_t(FE, OE) wholly inside (-0.05, 0.05), D_v(OE, FE) wholly inside (-0.02, 0.02) | Equivalent to the best order in hindsight within the margins. |
| H2 | D_t(FE, OE) wholly above 0.05, or D_v(OE, FE) wholly above 0.02 | A choice of order has material headroom. |
| H3 | neither | Neither is shown. |
| A | BINSEC has no wrong decision and no unconfirmed violation, D_t(FE, BINSEC) wholly above 0, D_v(BINSEC, FE) wholly above -0.02 | BINSEC is faster and loses no more verified trials than the margin. |

- **Stable** is stated only if all three levels give the same outcome for H1 to H3 and for A.
  Otherwise the levels are described one by one.
- **Change of the headroom.** On the queries built at all three levels, the headroom per trial at
  `-O0` and at `-O2` minus that at `-O1` is reported with its interval, without a rule.
- If CE is the better fixed order at a level (more verified trials, then less charged time), the
  contrasts against CE are reported as well.
- The `-O1` arm is a control. The result for `-O1` with early stop remains that of the early-stop study.
- The three levels are not independent samples, and no correction for several comparisons is made.
