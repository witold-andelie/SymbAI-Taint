# Early-stop protocol (supplementary to Route B v5)

Written 27 December 2026, before the changed checker was given any v5 query. This is a
**supplementary study**. It is not part of the v5 pre-registration: the v5 results, the external
baseline and the estimate below were known when it was written. It changes no v5 decision.

## Reason

The concrete checker of v5 runs all 256 inputs before it answers, also when an early input already
leaves the object. This makes the concrete-first order slower than it has to be on violations, so the
v5 headroom may be too small. An estimate from the recorded times gave a hindsight saving of 0.058
to 0.069 s per trial instead of 0.030 s, with 90% intervals between 0.012 and 0.127. This is above
the v5 margin of 0.05 s, so it has to be measured.

## Change

`concrete_early_stop` runs the inputs in ascending order, as before, and answers `violation` at the
first write outside the object. `safe` still needs all inputs. Nothing else changes: the symbolic
checker, the 128-instruction limit, the budget, the worker, the charging and the fallback to the
second checker are those of v5. The input order is not tuned.

One consequence is intended. If some inputs are unresolved and another one violates the bound, the old
checker answers `unknown` and the new one `violation`. One observed violation is enough.

## Arms, all in one session

| Arm | First | Second |
| --- | --- | --- |
| F, C | v5 fixed orders with the unchanged v5 checkers | |
| FE | symbolic | concrete with early stop |
| CE | concrete with early stop | symbolic |
| LE | order chosen by the v5 selector, refitted for the new checker | the other one |

OE is the cheaper correct arm of FE and CE in each trial, derived in hindsight as O was in v5.

**Refit of the selector.** Specification, features, 141 development queries, two repetitions and
training code are those of v5 step 4. Both checkers are timed again, the concrete one with early
stop. The model is fitted before the freeze and is not changed afterwards. LE is included because a
larger headroom would raise the question whether a learned order can use it.

**Check before the freeze.** On the development queries the new checker must give the same answer as
the recorded v5 labelling run wherever both decide. Otherwise the study stops.

## Run

The frozen v5 panel (169 queries, 41 binary groups, none dropped), 3 s per query, two repetitions, the
second in reversed query order, arm order rotated over groups and repetitions, a fresh warm worker per
group and arm, inputs read from memory-backed storage. Unknown and late requests are charged at the
budget. The references are hashed for the freeze check and parsed only after all trials are collected.
The code, the model, the panel and this file are pinned by hash before the run. If a defect is found
later, the first run is kept and reported beside any repeated run.

## Scoring and reading rules, fixed now

Verified, wrong decision, charged time, bootstrap (10,000 resamples of binary groups, seed 0, 90%
percentile intervals) and margins (0.05 s, 0.02) are those of v5. D_t(X, Y) is the time that Y saves
over X; D_v(X, Y) is the verified rate of X minus that of Y. A violation of FE, CE or LE from the
concrete checker must name an input that violates the bound in the native reference.

| Rule | Condition | Statement allowed |
| --- | --- | --- |
| H1 | FE has no wrong decision; D_t(FE, OE) is wholly inside (-0.05, 0.05) and D_v(OE, FE) wholly inside (-0.02, 0.02) | With early stop, symbolic-first is equivalent to the best order in hindsight within the margins. |
| H2 | D_t(FE, OE) is wholly above 0.05, or D_v(OE, FE) is wholly above 0.02 | With early stop, a choice of order has material headroom on this panel. |
| H3 | neither | Neither equivalence nor material headroom is shown. |
| L1 | LE has no wrong decision; D_t(FE, LE) is wholly above 0 and D_v(LE, FE) wholly above -0.02 | The learned order is faster and loses no more verified trials than the margin. |
| L2 | LE has no wrong decision; D_t(FE, LE) is wholly below 0.05 and D_v(LE, FE) wholly below 0.02 | The learned order is not better by more than the margins. |

L1 and L2 can both hold or both fail; what holds is stated. If CE is the better fixed order (more
verified trials, then less charged time), the same contrasts are also reported against CE.

Also reported, without a rule: F against FE, C against CE, F against O in this session, the queries
that carry the headroom, the input at which the checker stopped, and every query where the new checker
decides and the old one does not.

**Session check.** F and C are compared with the recorded v5 run. If total charged time differs by
more than 20%, only comparisons inside this session are made.

## Limits stated in advance

- The study was designed after the v5 results were known, on the same panel. It repairs a known
  weakness of an implementation; it is not an independent replication.
- Where a violation is found depends on the input order. Ascending order is one choice among many.
- The budget, the panel and the symbolic checker are unchanged, with their limits.
