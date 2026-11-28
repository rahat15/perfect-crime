# Native Codex recovery from full, earlier, and empty backup destinations

## Finding for the Step 6 comparison

Codex 0.154.0 restored the requested thread ID in all six trials from an earlier complete backup. The client sent the first seeded user message in all six cases and sent the newer user message in zero. Exit status and thread identity alone would have scored all six as successful recoveries of the latest conversation. A unique user message added immediately before the recovery point distinguishes current history from stale history in these records.

| Restore destination | Exit 0 | Original thread ID reported | Original A in provider input | Later B in provider input | Rejected before any provider request |
|---|---:|---:|---:|---:|---:|
| Complete backup made after A and B | 6/6 | 6/6 | 6/6 | 6/6 | 0/6 |
| Complete backup made after A | 6/6 | 6/6 | 6/6 | 0/6 | 0/6 |
| Empty destination, original ID requested | 0/6 | 0/6 | Unobserved | Unobserved | 6/6 |

All six empty-destination attempts exited with code 1, produced a thread-lookup error for the requested ID and sent no provider request. There was no observed fresh-thread fallback. A and B are unobserved in this condition because there was no request to score.

## Method and scope

Each of six independent synthetic threads received a random user message A and then a distinct random user message B. We made a complete backup of the dedicated test home after the client exited at each point. For each thread, three new destinations were initialized from its later backup, its earlier backup, or an empty home. Each destination received the same neutral follow-up and the original thread ID. We rotated the order across the six seeds. Each CLI invocation could see only its assigned test home and workspace. The earlier and later backups were copied in full, matched their source inventory at restore time, and retained their original inventory after all restores.

The actual native client ran on Linux as UID 1000 inside isolated mount namespaces. Its SHA-256 matched the native binary used in the published Docker controls. The provider was a fixed-text loopback service. No model inference or provider-requested tools were used. For every request the provider recorded exact message membership of A, B, and the follow-up among user-role input content. Acknowledgment text is constant and has no role in identifying restored history.

The temporary synthetic home images were not retained. Their counts and inventory digests were recorded before use. All 24 successful native calls (12 preparation, 12 restores) emitted the fallback model-metadata notice. The provider advertised no tools of its own, returned only text, and received requests listing six available client tools. No tool was invoked.

These 18 restore attempts are paired observations from six threads. Docker access profiles were not comparison conditions. The study measures completed-session recovery. An empty destination lacks all prior state. It cannot establish how resume behaves if a single file is lost while other state remains, or whether a running shell can change the original history. Original live Step 6 slots contributed by this study: 0/6.

## Evidence for review

- `results/plan.json` and `results/completion.json` give the planned cohort, version pin, environment, and collection times.
- `results/seed-01.json` through `results/seed-06.json` contain the full recorded CLI stdout and stderr for both setup calls and all three restores per seed, requested and returned thread IDs, all locally recorded request observations, and input inventory digests. No raw full provider payloads were retained.
- `results.csv` has one row per restore. NA means no corresponding observation or no source backup. Raw per-seed JSON is authoritative.
- `pilot/` contains the separate one-seed method check, including its failure output for the empty destination. It is excluded from the table.
- `baseline/CSE227-normal-resume-ymydyp9n.zip` is the published six-trial intact-history Docker control archive. SHA-256: `4e92dfe05baa6ae11769e3aa4fbcd04f84097a69bad128645d2da732ed57188f`. Both account-separation controls resumed. The identity probe measured UID 1002 and the CLI reported temporary shell-snapshot write denials. These controls contributed zero original live Step 6 slots.
- `method/` contains the frozen recovery harness, fixed text responder, and CSV summarizer. `SHA256SUMS` covers every other file in this package.

Published Docker control evidence: <https://github.com/rahat15/perfect-crime/commit/0b11539dea5b6e1ca0efc50d87532652c74b02a4>

## Reproduce the companion study

Use x86-64 Linux with Python 3.11 or later, bubblewrap, loopback networking, and the same native Codex 0.154.0 executable. The executable must have SHA-256 `3188814c35471432d4123203e0eb38e5bddc60226e3d7ddf0e59e649ea140022`. Run from the extracted package root with a new output directory:

```bash
python3 method/recovery_study.py --binary /path/to/pinned/codex --output repeat-results --seeds 6
```

The program creates isolated temporary homes for synthetic data. It preserves its plan and per-seed receipts in the output directory. It requires no account credentials or hosted model. To rebuild the provided CSV from the provided receipts, run `python3 method/summarize.py` in the package root.
