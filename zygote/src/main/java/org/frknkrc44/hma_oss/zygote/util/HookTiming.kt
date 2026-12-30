package org.frknkrc44.hma_oss.zygote.util

import org.frknkrc44.hma_oss.zygote.util.Logcat.logI

/**
 * Debug-only per-query timing for the package-manager hooks.
 *
 * ENABLED is a compile-time constant: when false (release), [timedHook] is a plain
 * call and the compiler drops the timing code entirely. Flip it to true in a local
 * debug build to A/B the hook cost per query:
 *   adb logcat -s HMA-OSS | grep HookTiming
 * It measures only the time spent inside HMA's hook body, not the stock PMS call.
 */
object HookTiming {
    const val ENABLED = false
    const val TAG = "HookTiming"
}

inline fun <T> timedHook(tag: String, label: String, block: () -> T): T {
    if (!HookTiming.ENABLED) return block()

    val start = System.nanoTime()
    val result = block()
    val micros = (System.nanoTime() - start) / 1000
    logI(HookTiming.TAG) { "$tag $label: ${micros}us" }
    return result
}
