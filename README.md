# SymbAI-Taint: Property-Directed Analysis Scheduling

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Python 3.13](https://img.shields.io/badge/Python-3.13-blue.svg)
![Status](https://img.shields.io/badge/status-research%20pilot-lightgrey.svg)

Code, experimental protocols and evidence notes for an academic study of which
local program-analysis operations to run under a limited computation budget.

## Overview

Binary program analysis can use several checks to answer the same scoped
property query, for example whether a memory write can go out of bounds for any
of 256 inputs. Some checks are cheap but incomplete. Others cost more and may
resolve queries that the cheaper checks leave open. The order matters when the
time budget is short.

**What is known.** Learned selection between whole verifiers can beat the best
single verifier when the verifiers have complementary strengths. The gap between
the best fixed choice and a per-query oracle limits what any selector can gain.
Recovered types can also help binary analysis, for example by removing
infeasible data dependencies.

**What is open.** The [related work we read](benchmarks/selective_analysis/route_b/related_work_type_pilots.md#what-remains-open)
does not settle two points for a small setting with two checkers, one
binary-level query and a budget of a few seconds:
- how much room a fixed order of both checkers leaves for a learned one;
- whether neural type predictions help to schedule checks beyond the structural
  features that a scheduler can compute itself.

**Main question.** How much can learned information improve on a fixed
symbolic-then-concrete cascade under the same budget?

| Step | Study | Outcome at the tested scale |
|---|---|---|
| 1. Try neural types in the scheduler | First Route B pilot, six authored programs | No stable gain. |
| 2. Check whether neural types add to structure, as the condition for a larger scheduling test | Type pilots v2 and v3 | Condition not met. By the pre-registered rules, neural types were not taken into a larger scheduling test. |
| 3. Try structural features in the scheduler | v4, and v5 question Q2 | No gain. In v5 the learned order was slower than the cascade. |
| 4. Measure how much any order could gain | v5 question Q1 | The oracle verified no extra trials and saved 0.030 s per trial, 90% interval [0.000, 0.067]. Equivalence within the 0.05 s margin was **not** shown. |
| 5. Compare the cascade with established tools | External baseline on the v5 queries, added after v5 | BINSEC was faster than the cascade and lost no verified trials. No clear order between the cascade and CBMC. |
| 6. Vary the concrete checker and the optimization level | Early stop and optimization levels on the v5 queries, added after v5 | With early stop, the oracle saved 0.063 s per trial [0.014, 0.122] and verified no extra trials. At `-O0` it also verified 10 of 290 trials more. BINSEC stayed faster at `-O0`, `-O1` and `-O2`. |
| 7. Repair the weakness that carried most of the headroom | Exact table reads in the symbolic checker, on the queries of steps 4 and 6 | The headroom fell to 0.010 s per trial [0.007, 0.014]. The repaired cascade is equivalent to the oracle within the margins at `-O0`, `-O2` and on the v5 queries. The repair saved 0.120 s per trial, and BINSEC was still faster. |
| 8. Give the concrete checker a faster engine | Concrete checker in a CPU emulator, on the queries of step 7 | **The better fixed order is reversed.** Concrete-first saved 0.092 s per trial [0.056, 0.147] over the repaired cascade and left 0.0005 s for any choice. It was faster than BINSEC on the v5 queries and at `-O2`, not counting the start of our process, and slower at `-O0`. |

Which fixed order is better therefore depends on the implementation of the
checkers. Of *our own* two checkers, the symbolic-first cascade was the better
order up to step 7, and concrete-first became the better one in step 8. Neither is
a strong baseline in general. After each of the last two steps, the better fixed order
left no room for a scheduler beyond the margins.

v4 and v5 say nothing direct about neural types: their learned order
uses structural features only. The [answers below](#key-results) keep the two
kinds of information apart.

The selector only ranks operations. Semantic checkers and fresh validation decide
each query. Unsupported behavior, incomplete evidence and expired requests
remain `unknown`, and only the offline evaluator reads the reference labels.

The repository name comes from the project's original goal, a taint-analysis
framework. The current study covers memory-write bounds queries and reports no
taint-analysis results.

![OPM system view of the frozen scheduling pilot](docs/architecture/system.svg)

## Main contributions

1. **A measured limit on order selection.** v5 compares the fixed cascade with a
   per-query oracle over both backend orders, against margins set in advance. It
   shows where the remaining time is lost, and it does not depend on any
   particular selector. The equivalence test itself was not passed. Two later
   studies repeat the measurement with a faster concrete checker and at three
   optimization levels. A third repairs the weakness behind most of the headroom
   and measures again. A fourth replaces the engine of the concrete checker, which
   reverses the better fixed order. Equivalence holds after each of the last two.
2. **Pre-registered tests of learned information.** v2 and v3 set the condition
   under which neural types would enter a larger scheduling test. v4 and v5 test
   a learned structural order against fixed orders on project-disjoint panels,
   with a bootstrap over binary groups. Each decision rule is frozen by SHA-256
   before its held-out data are evaluated.
3. **Sanitizer-screened benchmark construction.** Each extracted kernel's
   native reference also runs under AddressSanitizer and UBSan, with address
   randomization disabled. Kernels are excluded before the freeze if the
   reference shows undefined behavior or disagrees between compilers.

Supporting infrastructure, which answers no research question by itself:
- **Evidence and cost records.** The runner records the query, decisions,
  timeouts and charged time. Reference labels stay sealed until every trial is
  collected. v4 and v5 freeze their implementation and artifacts, and v5 records
  each change made before the freeze as a dated amendment.
- **Audited model integration.** An external adapter repairs DWARF4 location
  ranges in the isolated TYGR runtime. Guards validate native graph inputs and
  export the actual logits of the frozen 75-class checkpoint.

## Key results

| Question | Verified observation | Evidence |
|---|---|---|
| Did neural type information improve the scheduler? (first Route B pilot, the only panel built for this comparison) | **No stable gain.** Six authored programs, 24 trials per arm, same selector and budget. At the primary 0.15 s budget the type-blind arm resolved 16 trials, Top-1 resolved 14, unscored Top-K 12 and scored Top-K 13. At 0.50 s every arm resolved 18. | [Route B results](benchmarks/selective_analysis/route_b/README.md#wsl-results) |
| Can a fresh full-relation type model learn from the pinned corpus? (v1, development pilot) | Development Top-1 was 28/25/28 of 52 with messages and 25/25/25 without, against 11/52 for the frequency prior. The models mainly separated 32-bit from 64-bit values, so every `char*` was predicted as `struct*`. | [Training pilot](benchmarks/selective_analysis/route_b/README.md#training-pilot-results), [coverage diagnosis](benchmarks/selective_analysis/route_b/README.md#coverage-and-representation-diagnosis) |
| Does a deeper RGCN add type information on new projects? (v2, pre-registered) | **No R1.** On 200 new development variables, the four-layer RGCN reached 88, 59 and 83 correct across seeds. The deterministic structural baseline reached 121/200 and beat every GNN arm. The condition for a scheduling test with neural types was not met. | [Type pilot v2](benchmarks/selective_analysis/route_b/README.md#type-pilot-v2-results) |
| Does more training coverage help, and do neural scores add to structure? (v3, pre-registered) | **Neither.** With 1,460 training variables in 15 projects, the expanded RGCN reached 247, 251 and 239 of 571 fresh development variables. The structural baseline reached 269, so the condition for a scheduling test again failed. Two cautions apply. The stacked model that combined neural scores with structure (195, 243 and 121) was poorly conditioned, so it is not evidence for or against complementarity. Top-1 also rewards the common class: a control without graph messages reached 278 by predicting every 64-bit value as `struct*`. | [Type pilot v3](benchmarks/selective_analysis/route_b/README.md#type-pilot-v3-results) |
| Does a learned structural backend order beat the fixed orders? (v4, pre-registered; no neural arm) | **Not supported.** On 62 held-out queries in 17 binary groups, the symbolic-first cascade verified 120 of 124 trials in 35.1 s, and the learned order 110 in 60.9 s. The cascade matched the oracle on verified decisions. One ill-defined kernel (an out-of-buffer read) caused wrong decisions in both symbolic-first arms. | [Structural selection](benchmarks/selective_analysis/route_b/README.md#route-b-v4-structural-selection-results) |
| Is the cascade equivalent to the oracle, and is the learned order non-superior? (v5, pre-registered; no neural arm) | 169 sanitizer-screened queries in 41 binary groups, with no wrong decisions. **Q2 supported:** the learned order verified 326 of 338 trials in 113.7 s, against 332 in 97.0 s for the cascade, and was measurably slower. **Q1 not supported:** the oracle added no verified decisions. Its time headroom was 0.030 s per trial, with a 90% interval of [0.000, 0.067] s, so the upper bound exceeds the 0.05 s margin. All of it came from jsonsl and zopfli. | [Cascade headroom](benchmarks/selective_analysis/route_b/README.md#route-b-v5-cascade-headroom-results) |
| How does the v5 comparison change with the budget? (report-only, not pre-registered) | Reconstructed offline from the recorded 3 s run for budgets of 0.25-3 s. The reconstruction reproduces the recorded 3 s summary exactly. The cascade matched the oracle on time and verified decisions up to 1.0 s. Among the nine budgets evaluated, the oracle verified more only at 1.25, 1.5 and 2.0 s, by at most 10 of 338 trials (328 against 318 at 1.5 s). Its time advantage grew from 1.5 s and was largest at 2.5-3 s. The learned order's point estimate was slower than the cascade at every budget. | [Budget sensitivity](benchmarks/selective_analysis/route_b/README.md#route-b-v5-budget-sensitivity-report-only) |
| How does the cascade compare with established tools? (external baseline, not pre-registered as part of v5; protocol frozen before the run) | Same 169 queries and 3 s budget, all arms in one session, no wrong decisions. BINSEC verified 334 of 338 trials in 25.3 s, CBMC 330 in 60.8 s and the cascade 332 in 89.6 s. BINSEC saved 0.190 s per trial, 90% interval [0.085, 0.308]. For CBMC the interval [-0.050, 0.227] includes zero. CBMC reads the C source, and our checkers are Python on angr, so the times compare implementations as well as methods. | [External baseline](benchmarks/selective_analysis/route_b/README.md#external-baseline-on-the-v5-panel) |
| Does the headroom change if the concrete checker stops at the first violation? (added after v5, not pre-registered as part of it; protocol frozen before the run) | Same 169 queries and 3 s budget, no wrong decisions. The cascade verified 332 of 338 trials in 92.0 s and the oracle 332 in 70.9 s. The time headroom doubled to 0.063 s per trial, 90% interval [0.014, 0.122], so neither equivalence nor a material headroom is shown. The refitted learned order verified 326 in 102.7 s and did not beat the cascade. Six table lookups carry 85% of the headroom. | [Early stop](benchmarks/selective_analysis/route_b/README.md#early-stop-of-the-concrete-checker-on-the-v5-panel) |
| Do these results depend on the optimization level? (added after v5, not pre-registered as part of it; protocol frozen before the run) | The 160 project queries of v5, rebuilt at `-O0`, `-O1` and `-O2` (145, 160 and 146 could be used), no wrong decisions. The frozen rules give the same outcome at each level. The oracle saved 0.044, 0.063 and 0.066 s per trial. **At `-O0` it also verified 272 of 290 trials against 262**, all ten on five table lookups; at `-O1` and `-O2` it verified no more. BINSEC saved 0.386, 0.194 and 0.187 s per trial over the cascade. | [Optimization levels](benchmarks/selective_analysis/route_b/README.md#optimization-levels) |
| Is the headroom a matter of choice or a weakness of one checker? (added after v5, not pre-registered as part of it; protocol frozen before the run) | **Mostly a weakness.** The symbolic checker was changed to read constant tables exactly. On the v5 queries the repaired cascade verified 334 of 338 trials in 54.0 s, against 331 in 94.6 s before the repair and 334 in 50.6 s for the oracle. The remaining headroom is 0.010 s per trial, 90% interval [0.007, 0.014], so **equivalence within the margins is shown**, also at `-O0` and `-O2`. BINSEC needed 25.9 s for 334 trials. No wrong decisions. | [Exact table reads](benchmarks/selective_analysis/route_b/README.md#exact-table-reads-in-the-symbolic-checker) |
| Was symbolic-first the better order only because the concrete checker was slow? (added after v5, not pre-registered as part of it; protocol pushed before the run) | **Yes.** With the concrete checker in a CPU emulator, concrete-first verified 334 of 338 trials on the v5 queries in 19.7 s, against 334 in 50.7 s for the repaired cascade and 334 in 25.0 s for BINSEC. The oracle saved 0.0005 s per trial over it, 90% interval [0.0001, 0.0010], so equivalence within the margins is shown, also at `-O0` and `-O2`. At `-O0` BINSEC stayed faster and verified 286 of 290 trials against 274, because some inputs exceed our limit of 128 instructions. The start of our process (about 1 s per group) is not charged; with it, concrete-first would need 102.2 s. With 256 inputs, fast enumeration is itself a strong baseline. No wrong decisions. | [Emulated concrete checker](benchmarks/selective_analysis/route_b/README.md#emulated-concrete-checker) |
| Were earlier panels affected by undefined behavior? | The v5 sanitizer screen excluded 20 of 187 built kernels: 17 for undefined behavior and 3 because the native index disagreed between compilers. On the v4 panel it excluded only `sds-sdsAllocSize-L300`, the query behind every v4 wrong decision. Without that kernel, v4 has no wrong decisions and its decision is unchanged. | [Cascade headroom](benchmarks/selective_analysis/route_b/README.md#route-b-v5-cascade-headroom-results) |
| Does the frozen checkpoint support native inputs? | Seven of twelve functions have verified genuine entry predictions. Five were refused before inference for unsupported relation IDs. utf8proc and LZ4 have identical full entry logits, and their encoded input graphs are identical up to a node renumbering that preserves features, relations and readout. | [Native information assessment](benchmarks/selective_analysis/route_b/README.md#local-information-assessment) |
| Did a model-free deadline policy transfer to new projects? | On six newly selected source kernels from six disjoint projects, both methods verified 20/24 trials. The 100 ms policy added a paired median of 3.429 s per batch, so its coverage and cost transfer criteria failed. | [Disjoint-project test](benchmarks/selective_analysis/route_b/README.md#frozen-cutoff-test-on-six-new-projects) |

**Answers to the research questions**, each limited to the tested scale. RQ1 and
RQ2 were fixed for the original pilot. RQ3 and RQ4 name the questions that v4 and
v5 pre-registered.

| Question | Answer | What the evidence does not show |
|---|---|---|
| **RQ1.** Does neural type information improve the same scheduler under an equal budget? | No gain was shown. The only panel built for this comparison is the first pilot. The v2 and v3 conditions for a larger test were not met, so that test was not run. | That neural types are useless for scheduling. The pilot is small, and v2 and v3 measure type accuracy, not scheduling. |
| **RQ2.** Do the candidate set and its scores add value beyond Top-1? | Not supported in the first pilot, and not pursued further. | A general result about candidate sets or calibrated scores. |
| **RQ3.** Does a learned structural order beat the fixed cascade? | No. v4 did not support it. In v5 the learned order was non-superior within the margins, and slower. | A result for other features, model families or backends. |
| **RQ4.** How much could any choice between the two orders gain over the cascade? | In v5, no extra verified trials and 10.2 s of the cascade's 97.0 s (0.030 s per trial). With early stop in the concrete checker, 21.1 s of 92.0 s (0.063 s per trial). Extra verified trials at 3 s appeared only at `-O0`. After the symbolic checker had learned to read constant tables, 3.4 s of 54.0 s (0.010 s per trial) on the v5 queries, and no extra trials there or at `-O0` and `-O2`. With the emulated concrete checker, 0.2 s of 19.7 s over concrete-first, which is then the better fixed order. | That the cascade with the original checkers is equivalent to the oracle. Both intervals reach beyond the 0.05 s margin, to 0.067 s and 0.122 s. Equivalence is shown only after the repair. Which order is better for wider inputs was not tested. |

RQ4 helps to read RQ3: at 3 s, even a perfect choice of order would have verified
no additional trial on the v5 panel. This does not hold for unoptimized code: at
`-O0` it would have verified ten more, and none after the repair of the table
reads. These answers hold for our own two checkers.
On the same queries, a perfect choice between the cascade and BINSEC would have
saved only 0.002 s per trial over BINSEC alone. A fixed order that is no longer
the better one looks like an opportunity for a scheduler: over the repaired
cascade, the emulated checker opens a headroom of 0.092 s per trial, and reversing
the order once gains nearly all of it.

The earlier development observations remain in the chronological
[Route B README](benchmarks/selective_analysis/route_b/README.md) and the
[status record](docs/STATUS.md). They cover acquisition audits, deadline and
progress engineering, native input preparation, read-hook and relation-capacity
audits, and the type corpus, mapping and graph export.

## Installation

For the model-free pilot, use a Python environment with the
[minimal requirements](benchmarks/selective_analysis/requirements.txt).
The documented Windows stack uses Python 3.13.10 and angr 9.2.217. The Route B
v4 and v5 runs use an `angr-env` interpreter in WSL Ubuntu. They also need MinGW
gcc on Windows for the native fixtures, and gcc 9 with libasan and `setarch` in
WSL for the sanitizer screen. Native GlowGNN acquisition uses the original TYGR
stack in an isolated WSL environment. See
[runtime compatibility](docs/VERSION_COMPAT.md).

The emulated concrete checker also needs Unicorn 2.1.4 in a separate folder, named
by `SYMBAI_UNICORN_PATH`, so that angr keeps its own version.

```bash
python -m pip install -r benchmarks/selective_analysis/requirements.txt
```

## Data

| Panel | Where to find it | Purpose |
|---|---|---|
| Twelve generated ELF mechanisms | `benchmarks/selective_analysis/mechanisms.py` | Development fixtures for the original A–D runner. |
| Compiled integration and typed readiness | `benchmarks/selective_analysis/compiled_queries/`, `typed_complementarity/` | Workload-specific mapping, acquisition and operation checks. |
| Route B pilot | `benchmarks/selective_analysis/route_b/` | Six new authored programs and twelve fixed queries, grouped by program. |
| Type corpora v1-v3 | Built by `scripts/prepare_type_corpus_v3.py` and its predecessors | Pinned open-source projects with project-level train and development splits for the type pilots. |
| Route B v4 panel | Built by `scripts/build_route_b_v4_panel.py` | 62 held-out queries in 17 binary groups: Juliet CWE129 cases and kernels from the pinned corpora. |
| Route B v5 panel | Built by `scripts/prepare_route_b_v5_sources.py` through `scripts/build_route_b_v5_panel.py` | 169 sanitizer-screened queries in 41 binary groups. They are kernels from 38 new open-source projects pinned at fetched commits, plus Juliet 1.3 CWE124 cases. |
| Optimization-level panels | Built by `scripts/build_compile_level_panel.py` | The 160 project queries of the v5 panel, rebuilt at `-O0`, `-O1` and `-O2`. No new projects. |

The repository contains source fixtures, pre-registrations, scripts and offline
reference labels for the authored panels. Generated corpora, panels, freezes and
run records stay under the parent directory's `.scratch/selective_analysis/`,
and the Route B README names each one. The per-trial records of v4, v5 and the
five studies after v5, and the result summaries of the first pilot, v2 and v3, are
in [`route_b/records/`](benchmarks/selective_analysis/route_b/records/README.md). Obtain the pinned TYGR checkpoint,
upstream sources and the Juliet archive separately. Historical raw receipts stay
in local storage, with their identities recorded in the
[evidence log](docs/pilot_evidence.md). The utf8.h and b64 evaluation projects
are sealed and were never opened. The [reproducibility guide](docs/REPRODUCIBILITY.md)
describes what can run from a clean checkout.

## Reproducing the experiments

Use the repository root as the working directory. The development workspace
keeps generated files under the parent directory's `.scratch/selective_analysis/`.

| Check | Command | Runtime |
|---|---|---|
| Route B source reference | `python -B scripts/run_route_b_pilot.py --reference-only` | Windows or WSL, GCC |
| Route B grouped information comparison | `python -B scripts/run_route_b_pilot.py` | WSL `angr-env` plus original CPU `tygr-orig` |
| Original model-free pilot | `python -B scripts/run_selective_pilot.py --make-mechanisms --variants A B --budgets 1` | Python with angr |
| OPM contracts and rendering | `python -B scripts/validate_architecture.py --render` | Python and Graphviz |
| OPM views of the Route B studies and their OPL sentences | `python -B scripts/route_b_opm.py --write` | Python and Graphviz |
| Route B v4 test | Six ordered steps, from `scripts/regress_route_b_v4_backends.py` to `scripts/run_route_b_v4_panel.py` | Windows MinGW and WSL `angr-env` |
| Route B v5 test | Sixteen ordered steps, from `scripts/prepare_route_b_v5_sources.py` to `scripts/report_route_b_v5.py` | Windows MinGW and WSL `angr-env`; source fetching needs network access |
| Route B v5 budget sensitivity (report-only) | `python -B scripts/analyze_route_b_v5_budget.py --run <v5 run directory> --output <new directory> --figure` | Python with NumPy and Matplotlib, no angr |
| External baseline (CBMC 6.5.0, BINSEC 0.11.2) | `scripts/prepare_external_cbmc.py`, `scripts/prepare_external_binsec.py`, then `scripts/run_external_baseline.py` with `preflight`, `freeze` and `run`; see the [protocol](benchmarks/selective_analysis/route_b/external_baseline_protocol.md) | Windows MinGW for the inputs; WSL `angr-env` and both tools for the run |
| Early stop of the concrete checker | `scripts/run_early_stop.py` with `label`, `freeze` and `run`; see the [protocol](benchmarks/selective_analysis/route_b/early_stop_protocol.md) | WSL `angr-env` |
| Optimization levels | `scripts/build_compile_level_panel.py` and `scripts/prepare_external_binsec.py` for each level, then `scripts/run_compile_levels.py` with `freeze` and `run`; see the [protocol](benchmarks/selective_analysis/route_b/compile_level_protocol.md) | Windows MinGW for the builds; WSL `angr-env` and BINSEC for the run |
| Exact table reads | `scripts/run_table_reads.py` with `check`, `freeze` and `run`; see the [protocol](benchmarks/selective_analysis/route_b/table_read_protocol.md) | WSL `angr-env` and BINSEC, on the panels of v5 and of the optimization levels |
| Emulated concrete checker | `scripts/run_emulation.py` with `check`, `freeze` and `run`; see the [protocol](benchmarks/selective_analysis/route_b/emulation_protocol.md) | As for the table reads, plus Unicorn 2.1.4 |
| Offline v4/v5 tests | `python -B -m pytest -q tests/test_route_b_v5_*.py tests/test_route_b_v4_*.py tests/test_structural_features.py` | Python, no angr |

The [reproducibility guide](docs/REPRODUCIBILITY.md#route-b-v4-and-v5-pipelines)
lists the v4 and v5 steps with their exact arguments and frozen artifacts. See the
[Route B protocol](benchmarks/selective_analysis/route_b/README.md#pre-registered-series)
for the pre-registrations and amendments, and the
[pilot guide](benchmarks/selective_analysis/README.md) for the original runner and
its offline evaluation command.

## Verification

- **Source reference.** The Route B runners check the full declared input range
  with independently compiled reference executables, before any analysis result
  is read.
- **Decision checks.** Decisive analysis results require fresh validation within
  the query scope. Type input and learned features affect priorities only.
- **Frozen protocols.** Each pre-registered run checks the SHA-256 pin of its
  design. v4 and v5 also check their implementation and artifacts, and v5 also
  checks its amendments. v5 requires the v4 backends to be byte-identical to the
  v4 freeze, and requires the v4 regression gate to pass again.
- **Native sanitizer screen.** v5 kernels whose reference shows undefined
  behavior, or disagrees between compilers, are excluded before the freeze.
- **Artifact checks.** The guarded model path preserves source and model hashes,
  location traces and logits. The local v23 synchronization passed 1,285 tests
  and validated 22 OPM views. The offline v4 and v5 suites pass 184 tests, and the
  early-stop, optimization-level and table-read tests pass 22. The 33 tests of the emulated
  checker need angr and Unicorn. See
  the [verification record](docs/VERIFICATION.md).

## Limitations

The findings hold at the tested scale:
- The type pilots used 200 (v2) and 571 (v3) development variables from two and
  three projects.
- The backend panels have 62 queries in 17 groups (v4) and 169 queries in 41
  groups (v5).
- v4 and v5 cover two backends, a 3 s budget per query and a finite domain of 256
  inputs per write-bound query. Smaller budgets were only reconstructed from the
  recorded 3 s run, as a report-only analysis.
- Their kernels are single functions taken from open-source C projects and Juliet
  test cases. They were built as x86-64 freestanding fixtures with MinGW-w64
  GCC 8.1, the project kernels at `-O1` and the Juliet cases at `-O0`. A later study
  rebuilt the v5 project kernels at `-O0` and `-O2`. Other compilers, architectures,
  functions with several inputs and whole-program binaries were not tested.
- One selector model family was tested: structural logistic and ridge regression
  with an expected-time order rule. The v5 selector was fitted on the 141 v4
  queries and tested on projects disjoint from every earlier corpus.
- Two external tools were compared, each in one configuration chosen on the v4
  queries. The queries are easy for them: the median time was 0.036 s for BINSEC
  and 0.067 s for CBMC. The results say little about scheduling on hard queries.
- Neural types were compared in a scheduler on one purpose-built panel only: six
  authored programs with 24 trials per arm. v2 and v3 use Top-1 type accuracy as a condition for a
  larger test. That is an indirect measure of scheduling value.

v5 did not establish that the cascade is equivalent to the oracle within the
time margin. The oracle bounds what a choice between the two tested orders could
have gained on the recorded trials. It does not bound other policies, such as
stopping the symbolic checker early. The early-stop study changed only the
concrete checker, the table-read study changed how the symbolic checker reads
memory, and the emulation study changed the engine of the concrete checker. With
only 256 inputs, enumeration is at an advantage, so the order found there need
not hold for wider inputs. On the two development queries with more than 1,024
inputs, concrete-first decided nothing within 3 s and symbolic-first decided both.
The table-read study needs one more caution. Its
repair was written with knowledge of the functions it had to handle, and it relies
on the small input domain. A stopping rule for the symbolic checker is untested here,
and [earlier work](benchmarks/selective_analysis/route_b/related_work_type_pilots.md#learned-selection-and-scheduling)
already predicts solving time to stop hard constraint solving.

The type interface relies on DWARF locations for variable identity, no fully
stripped inference result is reported, and scores are uncalibrated. These results
do not establish a general limit for other backend catalogs, model families or
query domains.

## Repository structure

```text
src/selective_analysis/            Query contracts, checkers, backends, selectors and evidence
benchmarks/selective_analysis/     Developer fixtures and run guides
  route_b/                         Pre-registrations, amendments, program groups and results
scripts/                           Experiment, panel-building and validation entry points
docs/architecture/                 OPM DOT sources, SVGs and frozen specifications
docs/pilot_evidence.md             Chronological evidence and receipt identities
tests/                             Contract, analysis and reproduction checks
src/pipeline.py and other src/ packages
                                   Legacy OPM taint pipeline (with scripts/run_pipeline.py,
                                   evaluate.py and run_batch_tests.py); not used by Route B
```

The [documentation map](docs/README.md) links the current guides and earlier
experiments on the separate legacy pipeline. Legacy modules carry a `LEGACY`
notice in their docstrings.

## Citation

Cite the [SymbAI-Taint repository](https://github.com/witold-andelie/SymbAI-Taint)
and the specific commit or experiment protocol used.

### Acknowledgements

The type studies of Route B build on TYGR: C. Zhu et al., "TYGR: Type inference on stripped
binaries using graph neural networks", USENIX Security 2024
([repository](https://github.com/sefcom/TYGR), commit `2803201`).

| Part | Origin | Used in |
| --- | --- | --- |
| Data-flow graph construction and the 75 type classes | TYGR | Studies 1 to 3 |
| Published model `x64.O0.base.model` | TYGR, unchanged | Study 1 |
| Field and time at which a register or memory read is recorded | our change to TYGR's read hooks | Studies 2 and 3 |
| Adapter for DWARF location lists | ours | Studies 1 to 3 |
| Relational networks (64 hidden units, 60 relations), trained from scratch | ours | Studies 2 and 3 |
| Structural baseline, computed from the same graphs | ours | Studies 2 and 3 |
| Schedulers and checkers | ours | all studies |

The results of Studies 2 and 3 therefore describe our networks and not TYGR. The upstream
repository has no license file, so its source code and weights are not distributed here.

## License

Project source is distributed under the [Apache License 2.0](LICENSE).
