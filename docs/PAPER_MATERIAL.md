# Research write-up: question, evidence and allowed claims

Updated 27 December 2026, after Route B v5 and the external baseline. This replaces the plan of 13 November 2026, which
predates the pre-registered series; that version is in the Git history. This is a guide for
writing, not text for a paper.

## The question

**How much can learned information improve on a fixed symbolic-then-concrete cascade under the same
budget?**

The setting is small and must be stated with the question: two checkers, one finite-domain
memory-write query on a binary function, 256 inputs, and a budget of at most 3 s.

The open points in the literature are listed, with their sources, in the
[related-work note](../benchmarks/selective_analysis/route_b/related_work_type_pilots.md#what-remains-open).
An introduction must name them. "There is little research on this" is not enough, and it would be
wrong: selection against an oracle and the downstream value of types have both been measured.

## Closed chain from question to conclusion

| Sub-question | Method | Result | Interpretation | Conclusion |
| --- | --- | --- | --- | --- |
| RQ1. Do neural types improve the scheduler? | First pilot: same selector and budget, with and without types; six authored programs. | At 0.15 s the type-blind arm resolved 16/24 trials, the neural arms 14, 12 and 13. At 0.50 s all resolved 18. | No stable gain on a small authored panel. | Not shown. |
| RQ1, condition for a larger test | v2 and v3: do neural type scores beat, or add to, a structural baseline? | v2: 121/200 for structure, 59-88 for the four-layer GNN. v3: 269/571 against 239-251. | The pre-registered condition was not met, so the larger scheduling test was not run. | Open beyond the pilot's scale. |
| RQ2. Do candidate sets and scores add to Top-1? | First pilot. | 12 and 13 of 24, against 14. | Not supported. The two Top-K arms chose the same first operations. | Not pursued. |
| RQ3. Does a learned structural order beat the cascade? | v4 and v5 Q2, on projects not used before. | v4: 110 of 124 trials in 60.9 s, against 120 in 35.1 s. v5: 326 of 338 in 113.7 s, against 332 in 97.0 s. | No gain in either test. In v5 the 90% interval of the time difference excludes zero. | No, for this selector family. |
| RQ4. How much could any order gain? | v5 Q1: an oracle over both orders, with margins set in advance. | No extra verified trial. 0.030 s per trial, 90% interval [0.000, 0.067]. | There was no verified headroom at 3 s. The time headroom comes from five kernels in two projects. | Measured. Equivalence within 0.05 s **not** shown. |
| Added after v5: is the cascade competitive with established tools? | External baseline: CBMC and BINSEC on the v5 queries, protocol frozen before the run. | BINSEC 334 of 338 trials in 25.3 s, CBMC 330 in 60.8 s, cascade 332 in 89.6 s. | BINSEC saved 0.190 s per trial [0.085, 0.308]. No clear order with CBMC. | The cascade is not a strong baseline in general. |
| Added after v5: does the headroom belong to the choice or to a weakness of a checker? | Exact table reads in the symbolic checker, same queries, protocol frozen before the run. | Headroom 0.010 s per trial [0.007, 0.014] after the repair. The repair saved 0.120 s per trial [0.017, 0.241]. | Most of the headroom was the effect of one weakness. | Equivalence within the margins shown after the repair. |
| Added after v5: is symbolic-first better only because the concrete checker is slow? | Concrete checker in a CPU emulator, same queries, protocol pushed before the run. | Concrete-first 334 of 338 trials in 19.7 s, repaired cascade 334 in 50.7 s, BINSEC 334 in 25.0 s. Headroom over concrete-first 0.0005 s [0.0001, 0.0010]. At `-O0` BINSEC is faster and verifies 12 trials more. | The better order depended on the implementation. On 256 inputs, fast enumeration is a strong baseline. | Yes. The choice is still worth almost nothing over the better order. |

RQ4 supports the reading of RQ3: at 3 s, a perfect choice of order would have verified nothing more
on this panel. RQ1 stands apart from RQ3 and RQ4, because v4 and v5 have no neural arm.

The external baseline limits RQ3 and RQ4 to the project's own two checkers. A perfect choice between
the cascade and BINSEC would save only 0.002 s per trial over BINSEC alone. The study was added after
v5 and must be reported as such.

v4 is not a continuation prescribed by v3. The v3 rule for its outcome was to report a negative
result and stop. v4 asked a new question and has its own pre-registration.

## What each claim rests on

**Supported by our own data**
- The learned structural order did not beat the cascade in v4 or v5, and was slower in v5.
- On the v5 panel at 3 s, the oracle verified no further trial and saved 10.2 s of 97.0 s.
- In v2 and v3, the structural baseline predicted more types correctly than the GNN with messages.
- The sanitizer screen excluded 20 of 187 kernels: 17 for undefined behavior, 3 because the native
  index disagreed between compilers. The only v4 kernel it excluded explains every v4 wrong
  decision.

- On the v5 queries, BINSEC was faster than the cascade and lost no verified trials.
- With the emulated concrete checker, concrete-first was faster than the repaired cascade in all three
  sets, and faster than BINSEC on the v5 queries and at `-O2`, not counting the start of our process.
- With inputs widened to 2^32 values, the best choice per query among four methods was better than
  BINSEC alone on two queries in two projects (exploratory, known kernels).

**Supported by the literature, consistent with our data**
- A selector can gain little when the gap to the oracle is small (Kerschke et al.).
- A learned strategy may hardly help where simple heuristics already do well (Learch on small
  programs).

**Hypotheses without direct evidence here**
- Stopping the symbolic checker early would recover part of the time headroom.
- Queries that are hard for established tools, such as larger programs or other optimization levels would leave more room for selection.
- Neural types could still help a scheduler in other settings.

## Statements to avoid

| Avoid | Why | Use instead |
| --- | --- | --- |
| "The cascade is near-optimal", "close to the oracle", "the headroom is small" | v5 Q1 failed its equivalence test. | Give the estimate, the interval and the margin, and say that equivalence was not shown. |
| "Strong cascade", "strong baseline" | BINSEC was faster on the same queries. | "The best fixed order of our two checkers". |
| "Symbolic-first is the better order", without the version of the checkers | The emulated concrete checker reversed the order. | Name the version, or say "the better fixed order". |
| "Our checkers are faster than BINSEC" | It holds for 256 inputs, optimized code and a running process. With the start of our process, BINSEC is faster. | Name all three conditions. |
| "BINSEC's method is better" | The tools also differ in implementation language and solver bindings. | "BINSEC decided these queries faster", with the versions and settings. |
| "Neural types add no information" | v2 and v3 measure Top-1 accuracy. The v3 stacked model was poorly conditioned. | "The neural scores did not exceed the structural baseline." |
| "Neural types do not improve on the cascade" | They were never compared with the cascade in v4 or v5. | "The condition for that test was not met." |
| "The neural model never beat the baseline" | In v3 a control without graph messages reached 278/571 by predicting every 64-bit value as `struct*`. | "The GNN did not beat the structural baseline", and report the control. |
| "Few studies compare with an oracle" | It is standard in algorithm selection; Graves reports it. | Name the setting that has not been measured. |
| "All 20 kernels had undefined behavior" | Three were excluded because compilers disagreed. | "17 and 3". |
| A title with "GNN" as the tested cause, or with "taint analysis" | The neural evidence is indirect, and there is no taint result. | A title on learned scheduling, the two checkers and the evaluation. |

## Scope wording

- Kernels are single functions, built for x86-64 as freestanding fixtures with MinGW-w64 GCC 8.1 at
  `-O1`. Results do not cover whole programs, other architectures or other optimization levels.
- Use "modeled witness" and "excluded within the declared query scope". A scoped exclusion does not
  prove a program correct.
- Use "DWARF-assisted acquisition". No fully stripped type recovery is claimed.
- Neural scores are uncalibrated.
- The budget analysis below 3 s is report-only and was added after the v5 decision.
- Scores from the legacy Juliet pipeline are historical and are not evidence for any question here.

## Check before submission

1. Each open point named in the introduction has a method, a result and a conclusion.
2. Each sentence in the discussion belongs to one of the three groups above, and hypotheses are
   marked as such.
3. Each number traces to the [Route B results](../benchmarks/selective_analysis/route_b/README.md)
   or to a retained evidence file.
4. Each cited work was read. The related-work note marks those seen as abstract or excerpt only.
5. The title and abstract promise nothing that the results do not show.

See [STATUS](STATUS.md) for the current state.
