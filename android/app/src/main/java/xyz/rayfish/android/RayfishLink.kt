package xyz.rayfish.android

/**
 * A `rayfish://` link, parsed as the core parses it, so that the question the
 * user answers names the action that will run.
 */
data class RayfishLink(val verb: Verb, val uri: String) {
    enum class Verb { JOIN, PAIR }

    companion object {
        fun parse(input: String): RayfishLink? {
            val uri = input.trim()
            if (!uri.startsWith("rayfish://")) return null
            val parts = uri.removePrefix("rayfish://").removeSuffix("/").split("/", limit = 2)
            if (parts.size != 2 || parts[1].isEmpty()) return null
            val verb = when (parts[0]) {
                "join" -> Verb.JOIN
                "pair" -> Verb.PAIR
                else -> return null
            }
            return RayfishLink(verb, uri)
        }
    }
}
