<!-- fr:journal-schema=6 -->
# Journal: 2026-12-console-review--console-review

<!-- fr:journal kind=discovery scope=debug id=42edfe841d0d created=2026-12-29T09:28:02+00:00 -->
### 42edfe841d0d · discovery · Reproduction: ten console review findings

Frank declares cluster-qualified selectors and nested smoke directories. Flat fixtures skipped both. Missing OS evidence verified, incomplete scans aged alarms, concurrent saves and retries shared unguarded resources, cached decisions ignored holds, branch writes assumed main, and reset or terminating pods reached unsafe lifecycle paths.

<!-- fr:journal kind=discovery scope=debug id=8b9824e03b06 created=2026-12-29T09:28:16+00:00 -->
### 8b9824e03b06 · discovery · Root cause: mismatched declarations and stale observations

Policy and smoke ingestion dropped selector, cluster or revision information. Verification and alarm retirement treated missing evidence as success. Actions relied on snapshots rather than reservations or write-ahead state. A nil clock and hard-coded ref bypassed existing defaults.

<!-- fr:journal kind=discovery scope=debug id=23aaeac7590d created=2026-12-29T09:30:36+00:00 -->
### 23aaeac7590d · discovery · Delivery boundary

Devcontainer, automated checks and independent Opus review only. No cluster credentials, rollout, activation or release.

<!-- fr:journal kind=repro scope=debug id=d76e3e056d69 created=2026-12-29T09:35:52+00:00 -->
### d76e3e056d69 · repro · Reproduce with Frank declarations, degraded reads and overlapping actions

Use frank@a49c566d app facts, policy and both smoke trees. Compare a Cilium patch and minor; evaluate ready nodes with no smoke or declarations. Drop application reads for three scans, overlap Save and RetryCI, hold an already-built item, set a non-main ref, reset the session ledger with no injected clock, and leave the pod present after DELETE.

<!-- fr:journal kind=hypothesis scope=debug id=351829a74b87 created=2026-12-29T09:35:59+00:00 -->
### 351829a74b87 · hypothesis · Stale or incomplete state drives each failing decision

Trace the policy and evidence through Load, Build, verify and alarms; inspect lock coverage up to rename, retry dispatch, hold decision and UID cleanup. Compare reads and writes with the configured repository ref.

<!-- fr:journal kind=root-cause scope=debug id=9ec1f9667a4d created=2026-12-29T09:36:06+00:00 -->
### 9ec1f9667a4d · root-cause · The console acts without preserving the authoritative input

Flat and unqualified parsing skipped real rules and smoke. OS and alarm gates accepted partial observations. Saves shared one temporary path, retries had no reservation, merges trusted cached holds, and writes ignored FrankRef. Cleanup deleted evidence before saving completion and the reset path skipped the default clock.

<!-- fr:journal kind=finding scope=debug id=3e906b885401 created=2026-12-29T09:41:43+00:00 state=fixed -->
### 3e906b885401 · finding [fixed] · R1–R10: policy, verification, persistence and dispatch

cb9cef7728: FrankPolicyContract and FrankRenovatePolicyAndCountdown cover policy, qualified smoke and OS routing. ForwardOSNeedsTargetRevisionAndCompleteClusterSmoke and the verifier cover evidence. ConcurrentUse, StrandedSessionPodsAfterResetAlarmOnceThenEnd and FinishSurvivesAsynchronousDeletionAndRestart cover persistence. IncompleteObservationsCannotRetireAlarms, HoldAfterScanBlocksEveryMergeRoute, ConcurrentCIRecoverySharesOneReservation and ConfiguredBatchAndRevertBase cover authoritative decisions. go test -race -count=1 passed for all 11 affected packages against Frank a49c566d (73 Frank and 12 Hop smoke declarations).
