# Honeypot B17 `pkg_visibility_correlator` — root-cause note

Status: **code-level root cause, not yet measured on device.** The on-device
result is unverified until a new Honeypot report is pasted back.

## Symptom (user report, Honeypot v2.6.4)

- B17 SUSPICIOUS T2 +25; the only Runtime hit.
- `timingPkgHits`: `com.sukisu.nova` (+105 µs), `com.rifsxd.ksunext` (+180 µs),
  `org.frknkrc44.hma_oss` (+157 µs). Each about 1.8× the ~108 µs baseline.
- Honeypot itself is **not** in the HMA hide list, so this is not hiding *from*
  Honeypot. Honeypot's own queries still pay the hook cost.

## Why only installed names are slow

B17 queries package names that are absent (baseline) and present (outliers).
A name that is not installed never reaches the per-package code in
`AppsFilterImpl.shouldFilterApplication`, because AOSP only runs the visibility
filter when a `PackageSetting` exists. So "installed" is the discriminator, and
any hook on that filter path adds cost only to installed names.

## Hook inventory (package-name query path, Android 13+ `PmsHookTarget33/34`)

| Hook | Runs for | Cost before this change | Name-dependent? |
|---|---|---|---|
| `AppsFilterImpl.shouldFilterApplication` (before) | installed names only | `getPackageNameFromPackageSettings` + **uncached** `Computer.getPackagesForUid` via reflection (`Method.invoke`) on **every call, for every caller** | **Yes. This is the cause.** |
| `ComputerEngine.getPackageInfoInternal` (after) | every name | `dumpArgs()` + `applyPackageHiding` (uid cache, then `shouldHide`) | No |
| `ComputerEngine.getApplicationInfoInternal` (after) | every name | same as above | No |
| `ComputerEngine.addPackageHoldingPermissions` / `generatePackageInfo` (before/after) | built `PackageInfo` only | `getPackageNameFromPackageSettings` + cached uid lookup | Yes, but only for list/info builds, not Honeypot's per-name call |
| `Computer.getPackageInfoInternal` (`PmsHookTarget34` getArchived) | every name | same | No |
| `PmsPackageEventsHook`, `PmsHookPMN`, Activity/Broadcast/Provider | other paths | not on the name-query path | — |

`PmsHookTarget31` (Android 12) already used the cached `getPackagesForUidLocal`
inside `shouldFilterApplication`. The uncached call was introduced only in
`PmsHookTarget33`, so it hit Android 13+ devices only.

## Root cause

In `PmsHookTarget33.shouldFilterApplication`, `findCallingApps` used
`getPackagesForUidCE`, which:

1. has no uid cache, so it made a reflective binder-local call to
   `Computer.getPackagesForUid` on every installed-package query;
2. ran before any scope check, so **non-target callers** (Honeypot, banking apps,
   everything) paid the cost;
3. ran for the target name lookup first (`getPackageNameFromPackageSettings`),
   before knowing whether the caller had any HMA scope at all.

`applyPackageHidingLambda` also resolved the target name and walked the caller's
package list before checking whether the caller could ever be filtered. A caller
with no HMA scope therefore paid per-name work on every query.

## Changes

1. **Gate for non-target callers.** `IFrameworkHook.isUidFilterable(uid)` returns
   true only if one of the uid's packages has an HMA scope entry. It is cached per
   uid in `HMAServiceDataHolder.uidFilterableCache` and cleared with the existing
   uid caches on config write/reload. `applyPackageHidingLambda` returns after one
   cached lookup when the caller is not filterable. This is semantically identical:
   `shouldHide` returns false for any caller without a scope entry.
2. **Uncached call removed.** `PmsHookTarget33.shouldFilterApplication` now uses
   `::getPackagesForUidLocal`, the cached uid lookup used by every other PM hook.
   `getPackagesForUidCE` and its reflective `Method` are deleted.
3. **Debug timing (off by default).** `util/HookTiming.kt` adds `timedHook`, which
   logs µs spent inside HMA's hook body per query when `HookTiming.ENABLED = true`.
   It is a `const`, so release builds pay nothing. It measures HMA's own cost, not
   the stock PMS call.

Unchanged: PR #219 PackageInstaller hook (`PackageInstallerSessionHook`), the
hide/absent semantics for filtered callers, Samsung paths, and Android 12-.

## Residual cost (not name-specific, not changed)

`BulkHooker.hookAfterCommon` reads and re-writes the return value through the
`HookData.result` setter on every hooked call. That is generic overhead for all
hooked methods, for missing and present names alike, so it cannot explain B17.
Any further reduction would mean restructuring the dispatch layer, which is out of
scope here.

## Micro-benchmark plan (on device, to prove parity)

Caller: a non-target app (for example a copy of Honeypot's package-query probe, or
a tiny test app that is not in any HMA template). Each run: 2000 warm-up calls,
then 20000 timed calls to `PackageManager.getPackageInfo(name, 0)`, median and MAD.

| Case | Name | Expected after fix |
|---|---|---|
| A | `does.not.exist.zz` | baseline |
| B | `com.rifsxd.ksunext` (installed, not filtered for caller) | ≈ baseline (was ≈1.85×) |
| C | `org.frknkrc44.hma_oss` (installed, self) | ≈ baseline (was ≈1.78×) |
| D | `com.sukisu.nova` (installed, if still present) | ≈ baseline (was ≈1.88×) |
| E | a stock installed name, e.g. `com.android.settings` | ≈ baseline |

Run the matrix twice: HMA module **disabled** (control) and **enabled** (new build).
Also run with `HookTiming.ENABLED` in a local debug build to read per-query HMA cost
from `adb logcat -s HookTiming`. Expect HMA's per-query cost to be a small constant for
non-target callers. Record the medians and MADs in the report.

## On-device checklist (user)

1. Install the new HMA build, reboot.
2. Honeypot is **not** in the HMA hide list.
3. Optional hygiene: uninstall the leftover `com.sukisu.nova` if present. The module
   does not rely on this. KSUN and HMA package names must also be fine.
4. Run Honeypot v2.6.4 twice. Expect B17 CLEAN or clearly weaker, with no stable
   high-weight hits on `com.rifsxd.ksunext` / `org.frknkrc44.hma_oss`.
5. Confirm B16 is still CLEAN and a normal APK install still works.
6. Paste the new report. Until then, **on-device result: unverified.**

## Out of scope

Kernel, SUSFS, NoMount, TrickyStore, keystore, seccomp, global PackageInstaller
disable, applicationId change, and claiming T1 CLEAN on unrelated probes.

## Round 2: device report SM-A055F (Android 14, API 34)

Report: `Honeypot_Report_SM-A055F_20261230_195426.md` (Honeypot v2.6.4).

- Verdict unchanged: SUSPICIOUS, only Runtime hit is B17 (T2 +25).
- `com.sukisu.nova` no longer flagged. Only `org.frknkrc44.hma_oss` (+343 µs,
  x1.92, w=97%) and `com.rifsxd.ksunext` (+298 µs, x2.14, w=96%) remain.
- `pkgTopTelemetry` shows target-query time about 2× control for those two only.
  Other manager names (`sukisu.ultra`, Magisk forks) add 8–22 µs, so the signal
  is specific to these two installed names.
- `aospFilterOverheadUs = 0`, `binderUncachedVerified = true`.

### What round 2 changed

Round 1 gated the name-query hooks. This round adds the same non-target fast path
to the remaining ungated per-call paths:

- `InstallerHookTargetBase.applyInstallerHiding` (`getInstallSourceInfo`,
  `getInstallerPackageName`, `isCallerInstallerOfRecord`, `getInstallerForPackage`):
  returns after one cached lookup for non-scoped callers.
- `PmsHookPMN.getNamesForUids`: same gate.

### What the code does not explain

On Android 14, after the gate, HMA does no name-dependent work for a non-scoped
caller. Every name-specific step (`getPackageNameFromPackageSettings`,
`shouldHide`, installer checks, `pms.isPackageAvailable`) now sits behind a caller
check that Honeypot fails. HMA/KSUN-only slowdown therefore is not explained by
HMA hook logic alone. Possible sources, not yet verified:

1. The build under test predates round 1 (no build marker in the report).
2. Stock PMS cost for those specific packages (manifest size, components,
   permissions). Stock cost is not changed by HMA.
3. Name-independent hook dispatch overhead, which the control should absorb
   but may not for names with large `PackageInfo`.

### Decisive A/B (run before any further code change)

1. Install round-2 build. Honeypot not hidden. Run v2.6.4 twice.
2. Disable the HMA Zygisk module (keep APK). Reboot. Run v2.6.4 again.
   - If B17 still flags HMA/KSUN with HMA module disabled: the signal is not
     from HMA hooks. Stop tuning HMA; it is stock PMS or the probe.
   - If B17 clears with module disabled: HMA hook dispatch is the cause. Next
     step is to unhook the name-query methods for non-scoped processes at
     install time, not just gate them.
3. Paste both reports.

Until a new report is pasted: on-device result unverified.

## Round 3: report 20:27 (SM-A055F, Honeypot v2.6.4)

Flagged: `com.rifsxd.ksunext` (+70.6 µs, x1.67) and `org.frknkrc44.hma_oss`
(+176.3 µs, x1.86). `com.sukisu.nova` is no longer installed and no longer flagged.

User test: disabling the whole HMA module clears B17, but root packages are then
detected. So the flagged names are the ones HMA hides from Honeypot, and the cost
is on the hidden path, not on normal lookups.

### Structural cause

- `shouldFilterApplication` runs only when the package exists. Absent names never
  reach it. So any hidden installed name pays extra hooked calls that an absent
  name does not.
- `getPackageInfoInternal` / `getApplicationInfoInternal` after-hooks also ran
  the full hide path even when the stock result was already null.

### Fix (round 3)

1. Hide at the shared lookup: `ComputerEngine.getPackageStateInternal(name, uid)`
   (AOSP 13–16), which runs for present and absent names alike. A hidden name
   returns null here, so the rest of the call is the same absent path as a
   missing package. Hook registered with `argumentCount = 2`.
2. After-hooks for `getPackageInfoInternal` and `getApplicationInfoInternal` return
   early when the result is already null. This removes the second hide pass and
   counter write for hidden names.
3. Non-scoped callers still take the one-lookup fast path (round 1/2 gate).

### Verify on device

- `adb logcat | grep "Invalid hook removed"`: if the line mentions
  `getPackageStateInternal`, the method name does not exist on this build, and
  round 3 did nothing. Report it and the Android build number.
- Run v2.6.4 twice with HMA enabled. Expect B17 CLEAN or weaker.
- With HMA enabled, confirm root packages (KSUN, Magisk forks) are still hidden
  from Honeypot.

Known limit: non-hidden installed names still pass through the
`shouldFilterApplication` hook, so they can still differ from absent names.

## Package ID change (build)

- Installed applicationId is now `org.frknkrc44.hma_ass` (set in root
  `build.gradle.kts` as `appApplicationId`).
- Kotlin source packages, namespaces, and the zygote module ID are unchanged.
- `BuildConfig.APP_PACKAGE_NAME` (common) and the provider authority follow the new ID.
- `zygote/src/main/assets/action.sh` uses the new ID.
- Installing this build requires uninstalling `org.frknkrc44.hma_oss`. Its config,
  templates, and logs do not carry over.
- This is a different package to Android and to name-based detectors. It does not
  change the B17 timing behavior by itself.
