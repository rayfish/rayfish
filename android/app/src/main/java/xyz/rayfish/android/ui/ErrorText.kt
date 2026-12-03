package xyz.rayfish.android.ui

import android.content.Context
import androidx.annotation.StringRes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ray_mobile.Node
import uniffi.ray_mobile.RayException
import uniffi.ray_mobile.errorMessage
import xyz.rayfish.android.NodeHolder
import xyz.rayfish.android.R

/**
 * The error in words for a toast. A core error's generated `message` is its
 * fields (`v1=...`), so it comes from the core's own wording instead.
 */
val Throwable.userMessage: String
    get() = if (this is RayException) errorMessage(this) else message.orEmpty()

/**
 * Run [call] on the node off the main thread, then [onOk] with its result. A
 * failure in either is reported through [onToast] as [errorRes] with the error
 * in words, so a reload in [onOk] that throws is toasted like a failed call.
 */
fun <T> CoroutineScope.ioCall(
    context: Context,
    onToast: (String) -> Unit,
    @StringRes errorRes: Int = R.string.error_failed,
    call: Node.() -> T,
    onOk: suspend (T) -> Unit = {},
): Job = launch {
    try {
        onOk(withContext(Dispatchers.IO) { NodeHolder.get(context).call() })
    } catch (t: Throwable) {
        onToast(context.getString(errorRes, t.userMessage))
    }
}
