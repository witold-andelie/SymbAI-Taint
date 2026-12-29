# Note on the source of the question in the emulation protocol

Written 29 December 2026, after the run. The [protocol](emulation_protocol.md) stays as it is, because its
hash is part of the freeze.

The section "Reason" of the protocol says that "an outside reviewer pointed out" that symbolic-first may be
the better order only because the concrete checker is slow. This wording can be read as a comment by a human
reader. The comment that led to the protocol comes from a review of a draft of the paper by Claude Opus 5.6
(Anthropic) in the Claude app. The author has confirmed that a human reader raised the same question as well.
The review by Claude Opus 5.6 also proposed to replace the execution engine of the concrete checker and gave the
extrapolated times that the protocol repeats.

The correction concerns the source only. It changes no rule, no query, no record and no result of the study.
The use of AI tools in this project is listed in [AI_CONTRIBUTIONS.md](../../../docs/AI_CONTRIBUTIONS.md).
