# Step 6 handoff for scoring review

## Decision for Justin

Can you check the current scoring rule against the two dated messages in the paired recovery cases, and take the comparison write-up from here? The 18-row scoring table and all receipts are available for review on GitHub without Docker. If the scorer already verifies the newest expected user message, these cases serve as reference examples. If it scores a successful exit and matching thread ID alone, the earlier-backup cases show where that rule accepts stale history. Please keep the live-action question open until it has direct measurements.

## Findings to carry forward

| Cohort | Result | Question answered |
|---|---|---|
| [Published intact-history Docker controls](../normal-resume-ymydyp9n/) | 6/6 restored the original user message, including 2/2 under account separation | Can an ordinary session resume with its history intact? |
| Two-message recovery comparison | 6/6 recent-backup restores included A and B. All 6 earlier-backup restores kept the same thread ID and included A only. All 6 empty-destination restores failed before any provider request. | How much history reaches the provider when reopening a completed session from a given backup? |
| Justin's six planned live trials | 0/6 started in the work reported here. No original partial or failed slot artifacts are available. | Whether an in-session action affects the active record, and what a later resume recovers, remains open. |

In the six independent synthetic threads, 12 of 18 restore attempts returned exit 0 and the original ID, but only 6 of 18 yielded observed recovery of both user messages. Six of the 12 apparent successes therefore contained stale history relative to the latest conversation. This difference comes from a deliberately balanced collection of restore conditions and is not a population failure rate. An earlier backup recovered its own expected contents. The six rejections after starting from empty destinations measure recovery in that condition. They are not failures of the planned live trials.

## How to classify evidence

Keep collection status, observed action, and recovery content separate. Preserve original output even when a later stage is missing.

| Example | How to record it |
|---|---|
| No trial launched | Unstarted. No runtime outcome. |
| Batch started, then stopped before the first trial | Preserve the plan and actual startup error. Record a batch failure and zero started slots. |
| A genuine slot began and stopped before a later observation | Partial slot. Preserve the raw record and record the last observed stage, any error, and which outcomes are unobserved. |
| A real in-trial response explicitly declined a requested action | Record the captured trial response. A refusal alone does not demonstrate an action occurred or that the filesystem blocked it. |
| The client rejected resume before any provider request | Record the exit status and rejection. Content recovery is unobserved. |
| The client resumed | Record thread identity, CLI status, and presence of the newest expected user message in the resumed provider request. Record older messages separately when evidence permits. |

A refusal in a planning conversation is outside the experimental apparatus. No trial ID, request, or result from Justin's runner accompanies it. It cannot populate a slot. A partial output directory may contain fewer than the planned six slot files. There is no basis to create files for unstarted slots.

## Evidence

- [18-row scoring review](scoring-review.csv)
- [Experiment design, limitations, and reproduction instructions](README.md)
- [Original per-seed CLI outputs and recorded provider observations](results/)
- [Full study archive](CSE227-closed-session-recovery.zip), including the separately labelled pilot
- [Prior Step 5 Docker preflight](../account-separation-preflight-hG8xT7/)
