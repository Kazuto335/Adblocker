package com.example.dnsadblocker.vpn

/**
 * Minimal IPv4 + UDP reader/writer.
 *
 * The tunnel only ever carries DNS, so this deliberately handles nothing else:
 * no fragmentation, no options, no TCP, no IPv6. Anything that does not look
 * like a plain IPv4/UDP datagram is dropped by returning null.
 */
object PacketUtils {

    const val PROTO_UDP = 17
    private const val IPV4_HEADER_SIZE = 20
    private const val UDP_HEADER_SIZE = 8

    class UdpDatagram(
        val sourceIp: ByteArray,
        val destIp: ByteArray,
        val sourcePort: Int,
        val destPort: Int,
        val payload: ByteArray,
    )

    /**
     * Parses the first [length] bytes of [packet] as an IPv4/UDP datagram.
     * Returns null for anything else.
     */
    fun parseIpv4Udp(packet: ByteArray, length: Int): UdpDatagram? {
        if (length < IPV4_HEADER_SIZE) return null

        val versionAndIhl = packet[0].toInt() and 0xFF
        if ((versionAndIhl ushr 4) != 4) return null

        val headerLength = (versionAndIhl and 0x0F) * 4
        if (headerLength < IPV4_HEADER_SIZE) return null
        if (length < headerLength + UDP_HEADER_SIZE) return null

        if ((packet[9].toInt() and 0xFF) != PROTO_UDP) return null

        // Drop fragments: we only accept packets with no fragment offset and no
        // "more fragments" flag, since reassembly is out of scope.
        val flagsAndOffset = readUShort(packet, 6)
        if ((flagsAndOffset and 0x1FFF) != 0) return null
        if ((flagsAndOffset and 0x2000) != 0) return null

        val totalLength = readUShort(packet, 2)
        val ipEnd = if (totalLength in (headerLength + UDP_HEADER_SIZE)..length) totalLength else length

        val sourceIp = packet.copyOfRange(12, 16)
        val destIp = packet.copyOfRange(16, 20)

        val sourcePort = readUShort(packet, headerLength)
        val destPort = readUShort(packet, headerLength + 2)
        val udpLength = readUShort(packet, headerLength + 4)

        val payloadStart = headerLength + UDP_HEADER_SIZE
        val payloadEnd = if (udpLength in UDP_HEADER_SIZE..(ipEnd - headerLength)) {
            headerLength + udpLength
        } else {
            ipEnd
        }
        if (payloadEnd <= payloadStart) return null

        return UdpDatagram(
            sourceIp = sourceIp,
            destIp = destIp,
            sourcePort = sourcePort,
            destPort = destPort,
            payload = packet.copyOfRange(payloadStart, payloadEnd),
        )
    }

    /**
     * Builds a complete IPv4/UDP packet ready to be written back into the tunnel.
     *
     * The UDP checksum is left at zero, which over IPv4 means "not computed" and
     * is accepted by every stub resolver. The IPv4 header checksum is mandatory
     * and is computed here.
     */
    fun buildIpv4Udp(
        sourceIp: ByteArray,
        destIp: ByteArray,
        sourcePort: Int,
        destPort: Int,
        payload: ByteArray,
    ): ByteArray {
        val udpLength = UDP_HEADER_SIZE + payload.size
        val totalLength = IPV4_HEADER_SIZE + udpLength
        val out = ByteArray(totalLength)

        out[0] = 0x45                                   // version 4, header length 5 words
        out[1] = 0                                      // DSCP / ECN
        writeUShort(out, 2, totalLength)
        writeUShort(out, 4, 0)                          // identification
        writeUShort(out, 6, 0x4000)                     // don't fragment
        out[8] = 64                                     // TTL
        out[9] = PROTO_UDP.toByte()
        writeUShort(out, 10, 0)                         // checksum placeholder
        System.arraycopy(sourceIp, 0, out, 12, 4)
        System.arraycopy(destIp, 0, out, 16, 4)
        writeUShort(out, 10, checksum(out, 0, IPV4_HEADER_SIZE))

        writeUShort(out, 20, sourcePort)
        writeUShort(out, 22, destPort)
        writeUShort(out, 24, udpLength)
        writeUShort(out, 26, 0)                         // UDP checksum: not computed

        System.arraycopy(payload, 0, out, 28, payload.size)
        return out
    }

    /** Standard one's-complement internet checksum (RFC 1071). */
    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var index = offset
        val end = offset + length

        while (index + 1 < end) {
            sum += readUShort(data, index).toLong()
            index += 2
        }
        if (index < end) {
            sum += ((data[index].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum shr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun readUShort(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    private fun writeUShort(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }
}
