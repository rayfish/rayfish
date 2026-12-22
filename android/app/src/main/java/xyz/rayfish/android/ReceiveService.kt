package xyz.rayfish.android

import android.app.Notification
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.content.ContextCompat
import io.sentry.android.core.SentryLogcatAdapter as Log
import java.io.File
import kotlin.concurrent.thread
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import uniffi.ray_mobile.FileOffer

/**
 * Takes or declines one incoming file offer on behalf of a notification action, so
 * a file sent by another peer can be saved without opening the app.
 *
 * The mirror image of [SendService], and foreground for the same reason:
 * `acceptFileOffer` blocks for the whole download, which is far longer than a
 * BroadcastReceiver may live and long enough for a background process to be
 * killed mid-transfer. Starting a foreground service from the background is
 * otherwise blocked, but tapping a notification action puts the app on the
 * system's temporary allowlist, which is the exemption this relies on.
 *
 * Progress and the final result are [TransferNotifier]'s: the core registers a
 * transfer as soon as the accept starts, and the pollers report it from there.
 * This service's own notification only exists because a foreground service must
 * have one, and goes away as soon as the accept returns.
 */
class ReceiveService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        val id = intent?.getLongExtra(EXTRA_OFFER_ID, -1L) ?: -1L
        if (intent == null || id < 0) {
            // Nothing to do, but a service started with startForegroundService
            // must still go foreground before it is allowed to stop, or the
            // system kills the process with a ForegroundServiceDidNotStartInTime
            // ANR. Post, then stop -- but under the same lock and the same
            // in-flight check as a finishing worker, or this no-op command would
            // drop a running accept out of the foreground and stop the service
            // out from under it.
            synchronized(lifecycle) {
                startForegroundNotification(getString(R.string.app_name), getString(R.string.notif_working))
                if (activeIds.isEmpty()) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                } else {
                    lastStartId = startId
                }
            }
            return START_NOT_STICKY
        }
        val offerId = id.toULong()
        val filename = intent.getStringExtra(EXTRA_FILENAME) ?: getString(R.string.fallback_file)
        val peer = intent.getStringExtra(EXTRA_PEER) ?: getString(R.string.fallback_peer)
        val size = intent.getLongExtra(EXTRA_SIZE, 0L).toULong()
        val mime = intent.getStringExtra(EXTRA_MIME) ?: ""

        // Take the offer notification down and stop the pollers reporting it
        // before any blocking work starts: the core only drops the pending entry
        // once acceptFileOffer actually runs on the worker thread below, so a
        // poll landing in between would otherwise post the offer straight back
        // over the action the user just took.
        OfferNotifier.markActedOn(applicationContext, offerId)

        val accepting = action == ACTION_ACCEPT
        // Registered before going foreground, under the lock a finishing
        // worker also takes. A worker whose `finally` lands between the two
        // would otherwise see the count reach zero and leave the foreground
        // again, dropping this command's transfer to a background service.
        synchronized(lifecycle) {
            // Even a duplicate is the newest command for stopSelf(startId).
            lastStartId = startId
            if (!activeIds.add(offerId)) return START_NOT_STICKY
            val foreground = startForegroundNotification(
                if (accepting) getString(R.string.notif_saving_file, filename) else getString(R.string.app_name),
                if (accepting) getString(R.string.notif_from_peer, peer) else getString(R.string.notif_declining_file, filename),
            )
            if (!foreground) {
                // Refused by the system (on Android 15+ usually the dataSync
                // daily quota). Running the accept as a plain background service
                // would get it killed mid-download, so fail the offer now and
                // leave it to the user to retry from the app.
                activeIds.remove(offerId)
                acceptingOffers.value = acceptingOffers.value - offerId
                if (accepting) OfferNotifier.markFailed(applicationContext, offerId)
                else OfferNotifier.clearActedOn(offerId)
                if (activeIds.isEmpty()) stopSelf(lastStartId)
                return START_NOT_STICKY
            }
        }

        // Blocking FFI work off the main thread. The cleanup is not best-effort:
        // anything thrown here used to be able to kill the thread before it left
        // the foreground, stranding an ongoing notification with no service
        // behind it to ever clear it.
        thread(name = "rayfish-receive-$startId") {
            try {
                if (accepting) accept(offerId, filename, peer, size, mime) else reject(offerId, filename)
            } catch (t: Throwable) {
                Log.e(TAG, "receive action $action for offer $offerId failed: ${t.javaClass.simpleName}")
                if (accepting) OfferNotifier.markFailed(applicationContext, offerId)
                else OfferNotifier.clearActedOn(offerId)
            } finally {
                // Only the last one out tears anything down. startForeground and
                // stopForeground are service-wide, not per start command, so a
                // short reject finishing while a long accept is still downloading
                // would otherwise drop that download to a background service and
                // strand its notification.
                //
                // stopSelf needs the same guard, which is the opposite of what it
                // looks like: it stops the service when the id *is* the most
                // recent start, so in exactly that reject-over-accept case the
                // reject's own `stopSelf(2)` destroyed the service while the
                // accept was still downloading. It also has to name the newest
                // start rather than ours, or the accept finishing second would
                // call `stopSelf(1)` while 2 is the most recent, which is a no-op
                // and leaves the service up for good.
                synchronized(lifecycle) {
                    activeIds.remove(offerId)
                    acceptingOffers.value = acceptingOffers.value - offerId
                    if (activeIds.isEmpty()) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf(lastStartId)
                    }
                }
            }
        }
        return START_NOT_STICKY
    }

    /** Fetch the file and move it into Downloads. The same two steps as the
     * own-device auto-accept path, and the same [DownloadsOutcome] bookkeeping:
     * the core reports the transfer DONE from inside acceptFileOffer, before a
     * single byte has been copied to Downloads, so a poller must see "pending"
     * from the first moment DONE can appear or it will post a result that claims
     * the wrong location. */
    private fun accept(id: ULong, filename: String, peer: String, size: ULong, mime: String) {
        val ctx = applicationContext
        val stage = receiveStagingDir(ctx)
        val key = TransferKey(peer, filename, size)
        DownloadsOutcome.markPending(key)
        try {
            NodeHolder.get(ctx).acceptFileOffer(id, stage.absolutePath)
        } catch (t: Throwable) {
            // The accept failed, so no Downloads outcome is ever coming for this
            // key: stop treating it as pending rather than making the result
            // notification wait out the timeout for a failure already known.
            DownloadsOutcome.clearPending(key)
            stage.delete()
            throw t
        }
        // Re-stamp now that the download is done and the copy is about to start.
        // The first mark only had to cover the wait for DONE to appear, and the
        // download itself can run far longer than the pending timeout.
        DownloadsOutcome.markPending(key)
        val reached = moveToDownloads(ctx, File(stage, filename), filename, mime)
        // Empty once the file moved; otherwise the file stays in it.
        if (reached) stage.delete()
        DownloadsOutcome.record(key, reached)
        Log.i(TAG, "saved offer $id (downloads=$reached)")
    }

    private fun reject(id: ULong, filename: String) {
        NodeHolder.get(applicationContext).rejectFileOffer(id)
        Log.i(TAG, "rejected offer $id")
    }

    /** Called on Android 15+ when the dataSync time limit runs out while this
     * service is foreground. The service must stop within a few seconds or the
     * system crashes the app. A running accept keeps going on its own thread,
     * and its `finally` still clears the bookkeeping. */
    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w(TAG, "foreground time limit reached, stopping")
        synchronized(lifecycle) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    /** False when the system refuses to let the service go foreground. That
     * throws ForegroundServiceStartNotAllowedException, an IllegalStateException
     * caught by its base type because the class only exists from API 31. */
    private fun startForegroundNotification(title: String, text: String): Boolean {
        TransferNotifier.ensureChannel(this)
        val notification = Notification.Builder(this, TransferNotifier.CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setOngoing(true)
            .build()
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIF_ONGOING, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
            } else {
                startForeground(NOTIF_ONGOING, notification)
            }
            true
        } catch (e: IllegalStateException) {
            Log.w(TAG, "could not go foreground", e)
            false
        }
    }

    companion object {
        private const val TAG = "RayfishReceive"
        private val activeIds = mutableSetOf<ULong>()
        private val acceptingOffers = MutableStateFlow<Map<ULong, FileOffer>>(emptyMap())
        val accepting = acceptingOffers.asStateFlow()

        /** Reserve before service delivery so repeated taps cannot queue two saves. */
        fun startAccept(context: Context, offer: FileOffer): Boolean = synchronized(lifecycle) {
            if (offer.id in acceptingOffers.value || offer.id in activeIds) return true
            acceptingOffers.value = acceptingOffers.value + (offer.id to offer)
            try {
                ContextCompat.startForegroundService(context, intent(context, ACTION_ACCEPT, offer))
                true
            } catch (t: Throwable) {
                acceptingOffers.value = acceptingOffers.value - offer.id
                Log.e(TAG, "could not start receive service", t)
                false
            }
        }

        // Clear of the VPN (1) and SendService (2) foreground ids. Shared by every
        // start command: two concurrent accepts are one service with one
        // foreground notification, and the last stopSelf(startId) takes it down.
        private const val NOTIF_ONGOING = 3

        /** Serializes going foreground against leaving it. Both the active IDs and
         * the foreground state are service-wide, so registering and posting must
         * not interleave with a worker removing its ID and tearing down. */
        private val lifecycle = Any()

        /** The most recent start command, which is the only id `stopSelf` acts
         * on. Guarded by [lifecycle]. */
        private var lastStartId = 0

        const val ACTION_ACCEPT = "xyz.rayfish.android.ACCEPT_OFFER"
        const val ACTION_REJECT = "xyz.rayfish.android.REJECT_OFFER"

        private const val EXTRA_OFFER_ID = "offer_id"
        private const val EXTRA_FILENAME = "filename"
        private const val EXTRA_PEER = "peer"
        private const val EXTRA_SIZE = "size"
        private const val EXTRA_MIME = "mime"

        /** The offer is carried in the intent rather than looked up by id at
         * action time: the pending entry is gone the moment the accept starts, so
         * a later re-read would find nothing to name the file or the peer with,
         * and both are needed for the Downloads bookkeeping. */
        fun intent(context: Context, action: String, f: FileOffer): Intent =
            Intent(context, ReceiveService::class.java).apply {
                this.action = action
                putExtra(EXTRA_OFFER_ID, f.id.toLong())
                putExtra(EXTRA_FILENAME, f.filename)
                putExtra(EXTRA_PEER, f.from)
                putExtra(EXTRA_SIZE, f.size.toLong())
                putExtra(EXTRA_MIME, f.mimeType)
            }
    }
}
