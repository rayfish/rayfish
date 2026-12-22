package xyz.rayfish.android

import android.app.Application
import android.content.pm.ProviderInfo
import android.net.Uri
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class)
class ShareableUriTest {
    private val context = RuntimeEnvironment.getApplication()

    @Test fun onlyContentOfOtherAppsCanBeShared() {
        shadowOf(context.packageManager).addOrUpdateProvider(ProviderInfo().apply {
            name = "OwnProvider"
            packageName = context.packageName
            authority = "own.files"
        })
        assertTrue(isShareable(context, Uri.parse("content://documents/first")))
        assertFalse(isShareable(context, Uri.parse("file:///data/data/x/files/secret_key")))
        assertFalse(isShareable(context, Uri.parse("content://own.files/secret_key")))
        assertFalse(isShareable(context, Uri.parse("content://10@own.files/secret_key")))
    }
}
