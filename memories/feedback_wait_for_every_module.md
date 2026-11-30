---
name: feedback-wait-for-every-module
description: Wait for every module a release publishes, not a representative one; the proxy fetches each module on its own and can cache a failed fetch for hours.
metadata:
  type: feedback
---

When a release step waits for the module proxy, check every published module at the tag, not only the root.

**Why:** proxy.golang.org fetches each module path separately. At v0.3.26 the tag vulncheck failed on `stores/gorm` while `stores/gae` resolved in the same run. `sshkeys@v0.3.26` returned a cached failed fetch for about ten hours, and nothing noticed, because `record-release-sums.sh` only waited for the root and nothing requires sshkeys (issues 580, 584).

**How to apply:** use `scripts/wait-for-release.sh` (`make wait-release V=...`) for any new release-time check. Before patching a flaky CI failure, re-run the failed run unchanged. A pass on re-run shows timing is the cause, and it costs nothing.
