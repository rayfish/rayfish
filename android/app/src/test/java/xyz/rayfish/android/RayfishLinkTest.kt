package xyz.rayfish.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RayfishLinkTest {
    @Test fun namesTheActionOfALink() {
        assertEquals(RayfishLink(RayfishLink.Verb.JOIN, "rayfish://join/abc"), RayfishLink.parse(" rayfish://join/abc "))
        assertEquals(RayfishLink.Verb.PAIR, RayfishLink.parse("rayfish://pair/abc/")?.verb)
    }

    @Test fun anythingElseHasNoAction() {
        listOf("rayfish://join/", "rayfish://join", "rayfish://other/abc", "https://join/abc", "abc").forEach {
            assertNull(it, RayfishLink.parse(it))
        }
    }
}
