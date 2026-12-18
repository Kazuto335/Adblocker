package com.example.dnsadblocker.dns

/**
 * Just enough DNS wire-format handling to read the queried name out of a
 * request and to synthesise a refusal for it.
 *
 * Only single-question queries are handled. Multi-question queries are
 * vanishingly rare in practice and are passed straight through to the upstream
 * resolver instead of being filtered.
 */
object DnsMessage {

    private const val HEADER_SIZE = 12
    private const val FLAG_QR = 0x80
    private const val LABEL_POINTER_MASK = 0xC0

    /**
     * Returns the lowercase domain being asked about, or null if [dns] is not a
     * well-formed single-question query.
     */
    fun questionName(dns: ByteArray): String? {
        if (dns.size < HEADER_SIZE) return null

        // Ignore anything that is already a response.
        if ((dns[2].toInt() and FLAG_QR) != 0) return null

        val questionCount = ((dns[4].toInt() and 0xFF) shl 8) or (dns[5].toInt() and 0xFF)
        if (questionCount != 1) return null

        val builder = StringBuilder()
        var position = HEADER_SIZE

        while (true) {
            if (position >= dns.size) return null
            val labelLength = dns[position].toInt() and 0xFF
            if (labelLength == 0) break
            // A compression pointer cannot legally appear in the question section.
            if ((labelLength and LABEL_POINTER_MASK) != 0) return null

            position++
            if (position + labelLength > dns.size) return null
            if (builder.isNotEmpty()) builder.append('.')
            builder.append(String(dns, position, labelLength, Charsets.US_ASCII))
            position += labelLength
        }

        if (builder.isEmpty()) return null
        return builder.toString().lowercase()
    }

    /**
     * Turns a query into an NXDOMAIN response for the same question.
     *
     * The question section is kept so stub resolvers can match the reply to
     * their outstanding request; everything after it (an EDNS OPT record, for
     * example) is dropped and the record counts are zeroed to match.
     *
     * NXDOMAIN is used rather than an `0.0.0.0` A record because it needs no
     * answer section and most apps give up immediately on it. If some app of
     * yours sulks over NXDOMAIN, synthesising an A record pointing at 0.0.0.0
     * is the usual alternative.
     */
    fun nxDomainResponse(query: ByteArray): ByteArray? {
        val questionEnd = questionSectionEnd(query) ?: return null

        val out = query.copyOfRange(0, questionEnd)
        out[2] = ((query[2].toInt() and 0xFF) or FLAG_QR).toByte()  // response, keep opcode + RD
        out[3] = 0x83.toByte()                                      // recursion available, RCODE 3
        out[6] = 0; out[7] = 0                                      // answer count
        out[8] = 0; out[9] = 0                                      // authority count
        out[10] = 0; out[11] = 0                                    // additional count
        return out
    }

    /** Offset of the first byte after the single question, or null if malformed. */
    private fun questionSectionEnd(dns: ByteArray): Int? {
        if (dns.size < HEADER_SIZE) return null

        val questionCount = ((dns[4].toInt() and 0xFF) shl 8) or (dns[5].toInt() and 0xFF)
        if (questionCount != 1) return null

        var position = HEADER_SIZE
        while (true) {
            if (position >= dns.size) return null
            val labelLength = dns[position].toInt() and 0xFF
            if (labelLength == 0) {
                position++
                break
            }
            if ((labelLength and LABEL_POINTER_MASK) != 0) return null
            position += 1 + labelLength
        }

        position += 4 // QTYPE + QCLASS
        return if (position <= dns.size) position else null
    }
}
