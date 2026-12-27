# External baseline protocol (supplementary to Route B v5)

Written 27 December 2026, before any external tool was given a v5 query. This is a **supplementary
study**. It is not part of the v5 pre-registration: the v5 results were known when it was written.
It does not change any v5 decision.

## Question

F, C, L and O in v5 are all built from two checkers written for this project on top of angr. Is the
fixed cascade F a credible reference, or do established tools decide the same queries better?

Two tools are compared with F in one session:

1. **CBMC 6.5.0**, a bounded model checker for C source code. It is the newest release with an
   official Ubuntu 20.04 package, the system on which v5 ran.
2. **BINSEC 0.11.2**, a symbolic execution engine for binaries. The executable and its libraries come
   from the official container image `binsec/binsec:0.11.2`, the newest image at the time. They run
   directly on the v5 system, because a container start would be charged to every query.

## Data

- **Development:** the 62 v4 panel queries. All tool settings are chosen here. The v4 answers were
  already known, and `sds-sdsAllocSize-L300-cap3` has undefined behavior, so it is ignored when
  settings are chosen.
- **Evaluation:** the frozen v5 panel, 169 queries in 41 binary groups. No query is dropped.
- The utf8.h and b64 projects stay sealed.

## Same query for every tool

For every input x in [0, 255], is the index of the query write below the declared capacity?

**CBMC input.** The archived adapter of each query is preprocessed with the fixture compiler
(MinGW-w64 GCC 8.1) and the fixture flags, so headers and macros are those of the binary. The Windows
calling-convention keywords are defined as empty, because x86-64 has one Windows calling convention.
A harness is appended. It assumes x <= 255, calls the kernel and asserts the bound. CBMC uses the
LLP64 data model, as the fixtures do. Only the query assertion and the unwinding assertions are
checked.

**CBMC settings**, chosen on the development queries among eight candidates: loops are unwound 2, 9,
33, 65 and then 257 times, each step as a new process, under one shared deadline. A violation at any
step is final. "Safe" requires that no loop or recursion unwinding assertion fails and that every
called function has a body. The default SAT solver is used.

**BINSEC input** is the same ELF fixture and query contract that the angr checkers receive. A script
loads the segments, assumes rdi <= 255, asserts the bound on the effective address at the write and
stops the path at the first visit of the write or at the return. "Safe" requires a finished
exploration with no pending or discontinued path, no unknown solver answer, no failed assertion and
no warning.

**BINSEC settings** are the defaults, with the depth limit raised to 100,000 instructions and the
limit on dynamic jump targets raised to 256, so that no path is cut. On the development queries the
other tested options (path order, alternative engine, common subexpressions) changed neither the
verdicts nor the time in a relevant way.

Both input sets are prepared before the run. A script or harness holds only the query.

## Run

- Budget 3 s of wall time per query and two repetitions, the second in reversed query order.
- F and C are **run again in the same session** with the unchanged v5 worker. The arm order rotates
  over groups and repetitions, as in v5. This controls for a change of machine state since v5. The
  recorded v5 run remains the official result for F, C, L and O.
- All arms read their inputs from memory-backed storage.
- Charged time is wall time from request to answer. For an external tool it includes process start
  and parsing. For F and C the worker is already warm, as in v5. Compilation and preprocessing are
  not charged to any arm.
- Unknown, late, crashed or unparsed requests are charged at the budget, as in v5.
- The references are hashed for the freeze check and parsed only after all trials are collected.

**Preflight.** Before the freeze, the v5 inputs may be parsed and converted without solving, to
check that the harness is accepted. No verdict is produced at that stage. Conversion fixes are
allowed only then and are recorded. The first preflight accepted 167 of 169 inputs. The two `ryu`
inputs use the GCC type name `__uint128_t`, which CBMC does not parse. The preparation now spells it
`unsigned __int128`, the same type. After the freeze nothing changes. If a defect is found later,
the first run is kept and reported beside any repeated run.

## Scoring

- **Verified:** decisive and in agreement with the native reference.
- **Wrong decision:** decisive and in disagreement. Each one is listed and examined.
- A violation reported by an external tool must name an input that violates the bound in the native
  reference. Otherwise the trial is not verified, is charged at the budget and is listed.
- Reported per arm: verified trials, total charged time, wrong decisions, unknown trials by reason.
- Contrasts use the v5 method: per-trial mean differences, percentile bootstrap over binary groups,
  10,000 resamples, seed 0, 90% intervals, margins 0.05 s and 0.02.
- D_t(X, Y) is the time that Y saves over X. D_v(X, Y) is the verified rate of X minus that of Y.

## Reading rules, fixed now

F is the F arm of the new session. T is one external tool. The rules are applied to each tool
separately, without a correction for two comparisons. The two tools are not ranked by a test.

| Rule | Condition | Statement allowed |
| --- | --- | --- |
| A | T has no wrong decision and no unconfirmed violation, D_t(F, T) is wholly above 0 and D_v(T, F) is wholly above -0.02. | T decides these queries faster than F and loses no more verified trials than the margin. |
| B | F has no wrong decision, D_t(F, T) is wholly below 0.05 and D_v(T, F) is wholly below 0.02. | T is not better than F by more than the margins. |
| C | Neither. | No clear order between F and T. |

A and B can both hold if T is faster by less than the margin. Then both are stated.

**Room for a selector.** P is the cheaper correct arm of F and T in each trial, and S is the better
single arm: more verified trials, then less charged time. If D_t(S, P) is wholly above 0.05, or
D_v(P, S) is wholly above 0.02, a choice between F and T has material room on this panel. Otherwise
this is not shown. If neither arm is correct, P takes the smaller charged time and counts as not
verified. P is derived in hindsight, so it is an upper bound and not a method.

**Session check.** The new F and C are compared with the recorded v5 F and C. If total charged time
differs by more than 20%, external times are compared only with the new session.

## Limits stated in advance

- CBMC reads source code. F and C read binaries. CBMC has types, variable names and array bounds
  that the binary does not contain, so this is a reference point and not a contest on equal
  information.
- CBMC is compiled C++. The project checkers are Python on angr. Charged time compares
  implementations and not only methods.
- The development results were known when this was fixed. In the full rehearsal on the 61 usable
  development queries, two repetitions each, F and CBMC verified 120 of 122 trials and BINSEC all
  122. Charged time over all 124 trials was 31.5 s for F, 15.1 s for CBMC and 5.1 s for BINSEC. The
  medians were 0.086, 0.067 and 0.036 s. A strong result on v5 is therefore expected and is not a
  discovery.
- BINSEC is OCaml with native solver bindings. It receives the same information as F and C, so it is
  the closer comparison, but it also differs from them in implementation language.
- A result here cannot show that learned ordering helps or does not help with other tools.
