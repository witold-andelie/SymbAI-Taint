# Related work for the type pilots and the scheduling tests (v1-v5)

Compiled on 21 November 2026 for the [v1-v3 type pilots](README.md#type-pilot-v3-results) and
extended on 27 December 2026 for the scheduling question of v4 and v5. "Verified" means the quoted
fact was read in the paper's text. "Abstract only" means only the abstract was read. No other claim
is made about these works. This is a targeted reading, not a systematic review: "not found" means
not found in these searches and texts.

## Neural type inference on stripped binaries

- **TYGR** (Zhu et al., USENIX Security 2024; [paper](https://www.usenix.org/conference/usenixsecurity24/presentation/zhu-chang),
  [code](https://github.com/sefcom/TYGR)). Verified in the paper text: per-function data-flow graphs
  with a GNN; 76.6% overall and 45.2% struct accuracy on x64 O0-O3. Functions are deduplicated by
  SHA-256 of sanitized disassembly before train/test/validation splits are created; the
  generalization test uses random functions from the larger TYDA corpus that are not in TYDAMIN.
  The paper states that accuracy peaks at around 80% as training size grows, partly because
  "some variable types cannot be effectively differentiated by only observing how the variables
  are used," and names caller/callee access patterns as future work.
  *Relevance:* our pilots use TYGR's graph construction and features, and split by project
  family instead of by deduplicated function. Our diagnosis (readout features differ only in
  width; distinguishing dereference evidence lies several hops away) is consistent with the
  limitation TYGR itself reports.
- **Dataset duplication.** Verified in the TYGR text: it cites Pal et al. ("len or index or
  count, anything but v1", on variable naming in decompilation) for 52% duplicate functions in
  the DIRT dataset, and reports that the DIRTY dataset has 56.9% duplicate functions and 65.5%
  train/test overlap, and that the STATEFORMER dataset averages 90% duplicates. TYGR states that
  such rates "will lead to inflated prediction accuracy."
  *Relevance:* supports project-level splits and clone screening as used here; results under
  such splits are not directly comparable with function-level benchmark accuracies.
- **XTRIDE** (Seidel, Thomas, Rieck; arXiv [2603.08225](https://arxiv.org/abs/2603.08225), accepted
  at CODASPY 2026; abstract only). An "improved n-gram-based approach", reporting 90.15% type
  inference accuracy on the DIRT dataset. *Relevance:* a non-neural statistical method that is
  competitive on a standard benchmark, in line with our structural baseline (A5) outperforming
  the GNN arms.
- **InterType** (Wang, Cui, McCamant, Zhai, Yew; arXiv [2610.26906](https://arxiv.org/abs/2610.26906);
  abstract only). Adds caller-callee data flow to a fine-tuned CodeArt Transformer and reports
  recall on O1 coreutils rising from 89.00% (intra-procedural CodeArt) to 91.76%. *Relevance:*
  inter-procedural context is the direction TYGR names; our graphs remain intra-procedural.

## Learned selection and scheduling

**What limits a selector**
- **Kerschke, Hoos, Neumann, Trautmann**, "Automated Algorithm Selection: Survey and Perspectives"
  (arXiv [1811.11597](https://arxiv.org/abs/1811.11597)). Verified: the gap between the single best
  solver and the virtual best solver (a per-instance oracle) indicates the gain that per-instance
  selection can reach in the best case. The gap is large when the algorithms have complementary
  strengths. *Relevance:* our oracle O plays the role of the virtual best solver, and the fixed
  cascade F is the reference. Measuring this gap is established practice, not a contribution here.

**Selection between whole verifiers or solvers**
- **Leeson and Dwyer (Graves)**, "Algorithm Selection for Software Verification using Graph Neural
  Networks" (arXiv [2201.11711](https://arxiv.org/abs/2201.11711)). Verified: a GNN selects among 10
  verifiers. At a 900 s limit it verifies 76% of the test set, against 87% for the virtual best
  selector. The paper also compares with an ideal static selector, and warns that a dynamic
  selector close to it may not repay its overhead. Benchmarks are split at random.
- **Beyer, Kanav, Kleinert, Richter**, "Construction of verifier combinations from off-the-shelf
  components" (Formal Methods in System Design 66, 2025,
  [doi](https://doi.org/10.1007/s10703-024-00449-y)). Verified: on 5,400 SV-COMP tasks,
  combinations of 2 to 8 verifiers solve more tasks on average than the best standalone verifier,
  and learned selection solves more than sequential or parallel portfolios.
- **Wen, Mow, Chen, Wang, Hsiao (PCC)**, "Enhancing Symbolic Execution by Machine Learning Based
  Solver Selection" (BAR 2019, [doi](https://dx.doi.org/10.14722/bar.2019.23080)). Verified in the
  introduction: choosing one of five SMT solvers per path constraint gives 1.12x and 1.85x speedups
  on two datasets, with prediction cost included.

  *Relevance:* these are positive results with complementary components. They concern whole
  source-level verifiers or SMT solvers, not two checkers for one binary-level query.

**Guiding one engine**
- **He, Sivanrupan, Tsankov, Vechev (Learch)**, "Learning to Explore Paths for Symbolic Execution"
  (CCS 2021, [page](https://eth-sri.github.io/publications/he2021learch)). Verified: more coverage
  than manual heuristics and their portfolio (8% more than the portfolio over 52 coreutils
  programs). On smaller programs the heuristics already covered most code, so Learch "hardly
  improved upon them". *Relevance:* a published case where little room is left on easy inputs.
- **Ruaro et al. (SyML)**, "Guiding Symbolic Execution Toward Vulnerable States Through Pattern
  Learning" (RAID 2021, [doi](https://doi.org/10.1145/3471621.3471865)); abstract only. Supervised
  path prioritization on binaries from features such as register and memory accesses, function
  complexity and system calls.
- **Luo et al.**, "Boosting Symbolic Execution via Constraint Solving Time Prediction" (ISSTA 2021,
  [doi](https://doi.org/10.1145/3460319.3464813)); abstract only. Predicts solving time so that the
  engine can stop a hard constraint early; reports 1.25x to 3x better solving efficiency in
  simulation. *Relevance:* an early give-up rule for our symbolic checker would not be a new idea.
  Any follow-up must compare with this work.

**Selecting analysis precision**
- **Oh, Yang, Yi**, "Learning a Strategy for Adapting a Program Analysis via Bayesian
  Optimisation", OOPSLA 2015 ([paper](https://prl.korea.ac.kr/papers/oopsla15-ohyayi.pdf)). Verified
  in the abstract: a learned strategy decides for each program part whether to apply a
  precision-improving technique. It answers 75% of the queries that need flow or context
  sensitivity at 3.3x the baseline cost, against 40x or more for the fully sensitive analysis. The
  TOPLAS journal version by Heo, Oh, Yang, Yi
  ([paper](https://kihongheo.kaist.ac.kr/publications/toplas18.pdf)) was seen in search excerpts
  only. *Relevance:* the closest precedent for selecting analysis operations from cheap program
  features.
- **Jeong, Jeon, Cha, Oh**, "Data-Driven Context-Sensitivity for Points-to Analysis", OOPSLA 2017
  ([paper](https://prl.korea.ac.kr/papers/oopsla17-oopsla242.pdf)); search excerpts only. Same
  data-driven selective-precision idea for context-sensitive points-to analysis.

## Simple baselines versus graph neural networks

- General graph-learning studies report structure-agnostic or simple heuristic baselines tying or
  beating GNNs under controlled protocols, for example "Graph as a feature: improving node
  classification with non-neural graph-aware logistic regression" (arXiv
  [2411.12330](https://arxiv.org/pdf/2411.12330)) and "On the Power of Heuristics in Temporal Graphs"
  (arXiv [2502.04910](https://arxiv.org/html/2502.04910)); titles and search excerpts only.
  *Relevance:* our A5/D5 result (a logistic regression on deterministic graph-structural features
  beating a small RGCN) matches this pattern. It is not presented here as a general claim.

## Downstream value of recovered types

An earlier version of this note said that downstream benefit is mostly treated qualitatively. That
was too strong: at least two works measure it.

- **Ye et al. (Manta)**, "Hybrid-Sensitive Type Inference Toward Type-Assisted Bug Detection for
  Stripped Binaries" (ASPLOS 2024, [doi](https://doi.org/10.1145/3622781.3674177)). Verified:
  inferred types remove infeasible indirect-call targets and data dependencies. The false-positive
  rate of bug detection is 23.1%, against 52.8% for the same tool with type checking disabled
  (Manta-Notype). Three of the 216 true bugs found without types are lost. *Relevance:* types have
  measured downstream value when they **prune facts**. Type inference there is not neural.
- **Tu, Jiang, Boehme (Vital)**, "Vulnerability-Oriented Symbolic Execution via Type-Unsafe
  Pointer-Guided Monte Carlo Tree Search" (arXiv [2408.08772](https://arxiv.org/abs/2408.08772)).
  Verified in the abstract and evaluation section: type-unsafe pointers, inferred by CCured, guide
  path exploration in KLEE and lead to more unique memory errors than existing search strategies.
  *Relevance:* type information can **prioritize paths**, here at source level and not from a
  neural model on binaries.

TYGR, XTRIDE, [TRex](https://www.usenix.org/conference/usenixsecurity25/presentation/bosamiya) and
[TypeMiner](https://mlsec.tu-berlin.de/docs/2019b-dimva.pdf) evaluate the recovered types
themselves. In a term search of the four texts we found no measurement of a downstream analysis with
and without the recovered types.

## What remains open

Three statements would be wrong and are not made: that learned selection has not been compared with
an oracle, that types have no measured downstream value, and that type information has never guided
exploration. Within the texts above, we did not find the following:

1. **Room left by a fixed order of both checkers in a small setting.** The selection studies combine 2 to 10
   whole verifiers or five SMT solvers. We found no measurement for two checkers that answer the
   same finite-domain query on a binary function within a few seconds, where the reference is a
   fixed cascade of both checkers and not a single tool. We also found no test against a margin set
   in advance, with uncertainty grouped by program.
2. **Scheduling value of neural types beyond structure.** Manta prunes facts and Vital ranks paths
   from source-level pointer types. We found no equal-budget test of whether type predictions of a
   neural model on binaries improve the order of checks, compared with structural features that the
   scheduler can compute itself.

How the project addresses them:

| Open point | Study | What it contributes | What stays open |
| --- | --- | --- | --- |
| 1 | v5 Q1 | The gap between the cascade and the oracle, with a grouped interval and a pre-set margin. | Equivalence was not shown. Budgets above 3 s and other query families. |
| 1 | External baseline on the v5 queries | The cascade against CBMC and BINSEC. BINSEC was faster and lost no verified trials, so the cascade is not a strong baseline in general. | Harder queries, other tools and other configurations. |
| 1 | v4, v5 Q2 | A learned structural order against the cascade on new projects. | Other features and model families. |
| 2 | First Route B pilot | A direct equal-budget comparison on six authored programs. | A comparison on real projects. |
| 2 | v2, v3 | A pre-registered condition for that larger comparison. It was not met. | Whether types could still help a scheduler despite lower type accuracy. |
