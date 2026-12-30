package org.frknkrc44.hma_oss.zygote.hook

import android.annotation.SuppressLint
import android.os.Binder
import android.os.Build
import androidx.annotation.RequiresApi
import icu.nullptr.hidemyapplist.common.OSUtils
import org.frknkrc44.hma_oss.zygote.util.CollectionUtils.firstOrNullWithType
import org.frknkrc44.hma_oss.zygote.util.ServiceUtils.getPackageNameFromPackageSettings
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.dumpArgs
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getArgument
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.APPS_FILTER_IMPL_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.COMPUTER_ENGINE_CLASS

@SuppressLint("PrivateApi")
@RequiresApi(Build.VERSION_CODES.TIRAMISU)
open class PmsHookTarget33 : PmsHookTargetBase() {
    override val TAG = "PmsHookTarget33"

    @Suppress("UNCHECKED_CAST")
    override fun load() {
        hooker.apply {
            // Samsung related fix
            if (OSUtils.isSamsung()) {
                hookAfter(
                    COMPUTER_ENGINE_CLASS,
                    "generatePackageInfo",
                ) { methodName, frame, hookData ->
                    applyPackageHiding(
                        methodName,
                        hookData,
                        { Binder.getCallingUid() },
                        { getPackageNameFromPackageSettings(frame.getArgument(1)) },
                        ::getPackagesForUidLocal,
                        null,
                    )
                }
            } else {
                hookBefore(
                    COMPUTER_ENGINE_CLASS,
                    "addPackageHoldingPermissions",
                ) { methodName, frame, hookData ->
                    applyPackageHiding(
                        methodName,
                        hookData,
                        { Binder.getCallingUid() },
                        { getPackageNameFromPackageSettings(frame.getArgument(2)) },
                        ::getPackagesForUidLocal,
                        null,
                    )
                }
            }

            // Parity fix (Honeypot B17): run on EVERY name lookup, present or absent.
            // A hidden package then takes the same stock path as a missing one
            // (null state), instead of running extra hooks only on the
            // present-package branch (shouldFilterApplication).
            hookBefore(
                COMPUTER_ENGINE_CLASS,
                "getPackageStateInternal",
                argumentCount = 2,
            ) { methodName, frame, hookData ->
                applyPackageHiding(
                    methodName,
                    hookData,
                    { frame.getArgument(2) as? Int },
                    { frame.getArgument(1) as? String },
                    ::getPackagesForUidLocal,
                    null,
                )
            }

            hookAfter(
                COMPUTER_ENGINE_CLASS,
                "getPackageInfoInternal",
            ) { methodName, frame, hookData ->
                // Already absent (e.g. hidden in getPackageStateInternal): nothing to do.
                if (hookData.result == null) return@hookAfter
                val args = frame.dumpArgs()

                applyPackageHiding(
                    methodName,
                    hookData,
                    { args.firstOrNullWithType() },
                    { args.firstOrNullWithType() },
                    ::getPackagesForUidLocal,
                    null,
                )
            }

            hookAfter(
                COMPUTER_ENGINE_CLASS,
                "getApplicationInfoInternal",
            ) { methodName, frame, hookData ->
                if (hookData.result == null) return@hookAfter
                val args = frame.dumpArgs()

                applyPackageHiding(
                    methodName,
                    hookData,
                    { args.firstOrNullWithType() },
                    { args.firstOrNullWithType() },
                    ::getPackagesForUidLocal,
                    null,
                )
            }

            hookBefore(
                APPS_FILTER_IMPL_CLASS,
                "shouldFilterApplication",
            ) { methodName, frame, hookData ->
                // Uses the cached uid->packages lookup like every other PM hook.
                // The previous uncached Computer.getPackagesForUid reflective call ran
                // on every existing-package query from every caller, which is the
                // name-dependent cost Honeypot B17 measures.
                applyPackageHiding(
                    methodName,
                    hookData,
                    { frame.getArgument(2) as? Int },
                    { getPackageNameFromPackageSettings(frame.getArgument(4)) },
                    ::getPackagesForUidLocal,
                    true,
                )
            }
        }
    }
}
