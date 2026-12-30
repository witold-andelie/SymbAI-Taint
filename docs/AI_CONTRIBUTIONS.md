# Use of AI tools

This ledger lists what AI tools did in this project. It was set up on 29 December 2026. Earlier rows were
reconstructed from the commit history, the logs of delegated tasks and the study documents; what these sources
do not settle is marked "to be confirmed by the author". The column "How the author verified it" is filled in
by the author only. An empty cell means that nothing has been stated yet, not that nothing was checked.

| Date | Tool and version | What it did | Study or section | How the author verified it |
| --- | --- | --- | --- | --- |
| 2026-06-04 | Claude Opus 4.8 | Co-author of the first commit (`e0992b5`), the earlier 13-stage pipeline | Legacy pipeline, not part of the studies | |
| 2026-11-10 to 2026-11-18 | Codex, gpt-6.1-sol | Code, tests, revision plans and reviews of the frozen pilot (v1 to v23) and the preparation of the first Route B pilot; version as stated by the author | Development before Study 1; Study 1, to be confirmed by the author | |
| 2026-11-20 to 2026-11-22 | Claude Opus 5.5, Claude Code | Study plans, coordination, code and documents | Studies 2 to 5 | |
| 2026-11-20 to 2026-11-24 | Codex, gpt-6.1-sol | Delegated code: training program, graph export, panel builders, report program, evidence archive; a review before the freeze of Study 5; documents | Studies 2 to 5 | |
| 2026-11-20 to 2026-11-22 | Grok, grok-4.6 | Delegated code: graph dataset, structural features, sanitizer screen; a review before the run of Study 5 | Studies 2 to 5 | |
| 2026-11-23 to 2026-11-28 | Claude Opus 5.5, Claude Code | README and documents, evidence archive, budget sensitivity | Study 5, documents | |
| 2026-12-27 | Claude Opus 5.6, Claude Code | Protocol, programs and run of the comparison with CBMC and BINSEC, and the probe with wide inputs | Study 6, probe | |
| 2026-12-27 | Grok, grok-4.6 | Two read-only reviews of the programs of the external baseline | Study 6 | |
| 2026-12-27 to 2026-12-28 | Claude Opus 5.6, Claude Code | Protocols, programs, runs and reports of the early stop, the optimization levels and the exact table reads | Studies 7 to 9 | |
| 2026-12-27 to 2026-12-29 | Claude Opus 5.6, Claude Code | Draft of the full text of both versions of the paper, including introduction, discussion and conclusion, from the archived result files; programs for tables and figures | Paper, all sections | |
| to be confirmed by the author | GPT-6, web version | Organized comments on drafts; the author has confirmed that all of these comments came from people | Paper | |
| 2026-12-28 | Claude Opus 5.6, Claude app | Reviewed a draft; recomputed Studies 4 to 7 and 9; proposed a faster execution engine for the concrete checker, which became Study 10, with extrapolated times and a prototype (the author has confirmed that a human reader raised the question as well); proposed changes to the OPM diagram, to the statements on TYGR and to the statistics | Study 10, paper | |
| 2026-12-29 | Claude Opus 5.6, Claude Code | Protocol, programs, run and report of the emulated checker; second computation of the main contrasts | Study 10 | |
| 2026-12-29 | Claude Opus 5.6, Claude app | Reviewed the revised draft; recomputed the totals of Study 10; proposed the design of Study 11 and measured four functions in advance | Study 11 (planned), paper | |
| 2026-12-29 | Claude Opus 5.6, Claude Code | This ledger, the note on the source of Study 10, the report on the development queries and their text in both versions of the paper (design, appendix, declaration); shorter design, results and appendix in the IST version; the repair by address, development runs with wider inputs, the list of candidate packages and the draft of the protocol of Study 11 | Study 10, Study 11 (planned) | |
| 2026-12-29 | Claude Opus 5.6, Claude Code | Review of the draft of Study 11 on the author's question: the headroom at 2^12 as a primary result and a condition for the third question; programs for the panels, the overlap check, the freeze and the run; built and screened the panel of 45 program groups and wrote the final protocol; found that seven functions of Study 5 have a string parameter, which the design and the paper did not say, and corrected both versions of the paper | Study 11 (planned), Study 5, paper | |
| 2026-12-30 | Claude Opus 5.6, Claude app | Reviewed the final text of the protocol of Study 11 after the panel was built and before any checker ran on it: Q2b over both orders, rules for the effect of the repair (H) and for the repair against a perfect choice (C), the start time in the comparison with BINSEC, and new conclusions, from the development data | Study 11 (planned) | |
| 2026-12-30 | Claude Opus 5.6, Claude Code | Computed the numbers of this review again, put its rules into the protocol and the program, and added the test that every combination of intervals gives one conclusion per question, the condition that BINSEC beats every order, and the shares for 45 groups | Study 11 (planned) | |
