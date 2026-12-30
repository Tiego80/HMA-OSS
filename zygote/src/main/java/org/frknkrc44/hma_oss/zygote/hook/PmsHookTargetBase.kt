package org.frknkrc44.hma_oss.zygote.hook

import icu.nullptr.hidemyapplist.common.Constants
import org.frknkrc44.hma_oss.zygote.service.HookData
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.Logcat.logI
import org.frknkrc44.hma_oss.zygote.util.Logcat.logV
import org.frknkrc44.hma_oss.zygote.util.timedHook
import java.util.concurrent.atomic.AtomicReference

abstract class PmsHookTargetBase : IFrameworkHook {

    @PublishedApi
    internal val lastFilteredApp: AtomicReference<String?> = AtomicReference(null)

    inline fun applyPackageHiding(
        methodName: String,
        hookData: HookData,
        crossinline findCallingUid: () -> Int?,
        crossinline findTargetApp: () -> String?,
        crossinline findCallingApps: (Int) -> Array<String>?,
        valueForHiding: Any?,
    ) = applyPackageHidingLambda(
        methodName,
        hookData,
        findCallingUid,
        findTargetApp,
        findCallingApps,
    ) { valueForHiding }

    inline fun applyPackageHidingLambda(
        methodName: String,
        hookData: HookData,
        findCallingUid: () -> Int?,
        findTargetApp: () -> String?,
        findCallingApps: (Int) -> Array<String>?,
        generateValueForHiding: () -> Any?,
    ) = timedHook(TAG, methodName) {
        val callingUid = findCallingUid()
        if (callingUid == null || callingUid == Constants.UID_SYSTEM) return@timedHook

        // Fast path: a caller with no HMA scope can never be hidden from. Bail out
        // before resolving the target name or walking the caller's package list, so
        // every package query from a non-target app costs one cached lookup.
        if (!isUidFilterable(callingUid)) return@timedHook

        val targetApp = findTargetApp() ?: return@timedHook
        logV(TAG) { "@$methodName incoming query: $callingUid => $targetApp" }
        if (dataHolder.shouldHideFromUid(callingUid, targetApp) == true) {
            hookData.result = generateValueForHiding()
            service.increasePMFilterCount(callingUid)
            logD(TAG) { "@$methodName caller cache: $callingUid, target: $targetApp" }
            return@timedHook
        }
        val callingApps = findCallingApps(callingUid)
        val caller = callingApps?.firstOrNull { service.shouldHide(it, targetApp) }
        if (caller != null) {
            logD(TAG) { "@$methodName caller: $callingUid $caller, target: $targetApp" }
            hookData.result = generateValueForHiding()
            val last = lastFilteredApp.getAndSet(caller)
            if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
            dataHolder.putShouldHideUidCache(callingUid, caller, targetApp)
            service.increasePMFilterCount(caller)
        }
    }
}
