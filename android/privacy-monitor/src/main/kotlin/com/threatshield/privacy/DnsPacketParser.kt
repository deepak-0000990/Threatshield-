package com.threatshield.privacy

import java.util.Locale

/**
 * Parsed representation of an IPv4/UDP RFC 1035 DNS query packet.
 *
 * Strictly DNS-only: inspects ONLY the queried domain name on UDP destination port 53.
 * NO TCP/TLS/HTTPS traffic is parsed, decrypted, or intercepted.
 */
data class ParsedDnsQuery(
    val transactionId: Int,
    val domain: String,
    val qtype: Int,
    val qclass: Int,
    val ipHeaderLength: Int,
    val dnsOffset: Int,
    val questionEndOffset: Int,
    val sourceIp: ByteArray,
    val destinationIp: ByteArray,
    val sourcePort: Int,
    val destinationPort: Int,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ParsedDnsQuery) return false
        return transactionId == other.transactionId &&
            domain == other.domain &&
            qtype == other.qtype &&
            qclass == other.qclass &&
            ipHeaderLength == other.ipHeaderLength &&
            dnsOffset == other.dnsOffset &&
            questionEndOffset == other.questionEndOffset &&
            sourceIp.contentEquals(other.sourceIp) &&
            destinationIp.contentEquals(other.destinationIp) &&
            sourcePort == other.sourcePort &&
            destinationPort == other.destinationPort
    }

    override fun hashCode(): Int {
        var result = transactionId
        result = 31 * result + domain.hashCode()
        result = 31 * result + qtype
        result = 31 * result + qclass
        result = 31 * result + sourceIp.contentHashCode()
        result = 31 * result + destinationIp.contentHashCode()
        result = 31 * result + sourcePort
        result = 31 * result + destinationPort
        return result
    }
}

/**
 * Minimal RFC 1035 DNS query parser and synthetic NXDOMAIN responder for IPv4/UDP packets.
 *
 * Privacy guarantee:
 * - Processes DNS queries only (IPv4, UDP protocol 17, destination port 53).
 * - Never performs TLS/HTTPS interception or reads encrypted application payloads.
 */
object DnsPacketParser {

    private const val IP_VERSION_4 = 4
    private const val UDP_PROTOCOL = 17
    private const val DNS_PORT = 53
    private const val UDP_HEADER_LEN = 8
    private const val DNS_HEADER_LEN = 12
    private const val MAX_COMPRESSION_JUMPS = 8
    private const val MAX_DOMAIN_LENGTH = 253

    /**
     * Attempts to parse [packet] as an IPv4/UDP DNS query targeting port 53.
     * Returns null for non-IPv4, non-UDP, non-DNS, response, or malformed packets.
     */
    fun parseQuery(packet: ByteArray): ParsedDnsQuery? {
        if (packet.size < 20 + UDP_HEADER_LEN + DNS_HEADER_LEN) return null

        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != IP_VERSION_4) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || packet.size < ihl + UDP_HEADER_LEN + DNS_HEADER_LEN) return null

        val totalLength = readU16(packet, 2)
        if (totalLength < ihl + UDP_HEADER_LEN + DNS_HEADER_LEN || totalLength > packet.size) {
            return null
        }

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != UDP_PROTOCOL) return null

        val sourceIp = packet.copyOfRange(12, 16)
        val destinationIp = packet.copyOfRange(16, 20)

        val sourcePort = readU16(packet, ihl)
        val destinationPort = readU16(packet, ihl + 2)
        if (destinationPort != DNS_PORT) return null

        val udpLength = readU16(packet, ihl + 4)
        if (udpLength < UDP_HEADER_LEN + DNS_HEADER_LEN || ihl + udpLength > totalLength) {
            return null
        }

        val dnsOffset = ihl + UDP_HEADER_LEN
        val dnsLimit = ihl + udpLength
        val transactionId = readU16(packet, dnsOffset)
        val flags = readU16(packet, dnsOffset + 2)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null

        val qdCount = readU16(packet, dnsOffset + 4)
        if (qdCount < 1) return null

        val (domain, afterNameOffset) = parseDomainName(packet, dnsOffset, dnsOffset + DNS_HEADER_LEN, dnsLimit)
            ?: return null
        if (domain.isBlank() || afterNameOffset + 4 > dnsLimit) return null

        val qtype = readU16(packet, afterNameOffset)
        val qclass = readU16(packet, afterNameOffset + 2)

        return ParsedDnsQuery(
            transactionId = transactionId,
            domain = domain.lowercase(Locale.ROOT),
            qtype = qtype,
            qclass = qclass,
            ipHeaderLength = ihl,
            dnsOffset = dnsOffset,
            questionEndOffset = afterNameOffset + 4,
            sourceIp = sourceIp,
            destinationIp = destinationIp,
            sourcePort = sourcePort,
            destinationPort = destinationPort,
        )
    }

    /**
     * Builds a synthetic IPv4/UDP DNS `NXDOMAIN` (RCODE=3) response packet echoing
     * the original question section so blocked domains fail cleanly at the DNS layer.
     */
    fun buildNxdomainResponse(queryPacket: ByteArray, parsed: ParsedDnsQuery): ByteArray {
        val questionBytes = queryPacket.copyOfRange(
            parsed.dnsOffset + DNS_HEADER_LEN,
            parsed.questionEndOffset,
        )
        val dnsLen = DNS_HEADER_LEN + questionBytes.size
        val udpLen = UDP_HEADER_LEN + dnsLen
        val ipHeaderLen = 20
        val totalLen = ipHeaderLen + udpLen
        val response = ByteArray(totalLen)

        // IPv4 header
        response[0] = 0x45.toByte() // Version 4, IHL 5 (20 bytes)
        response[1] = 0x00
        writeU16(response, 2, totalLen)
        writeU16(response, 4, parsed.transactionId)
        writeU16(response, 6, 0x0000)
        response[8] = 64.toByte() // TTL
        response[9] = UDP_PROTOCOL.toByte()
        // Swap source and destination IPs
        parsed.destinationIp.copyInto(response, destinationOffset = 12)
        parsed.sourceIp.copyInto(response, destinationOffset = 16)
        writeU16(response, 10, computeIpv4Checksum(response, ipHeaderLen))

        // UDP header (swap ports; checksum 0 is optional for UDP/IPv4 per RFC 768)
        writeU16(response, ipHeaderLen, parsed.destinationPort)
        writeU16(response, ipHeaderLen + 2, parsed.sourcePort)
        writeU16(response, ipHeaderLen + 4, udpLen)
        writeU16(response, ipHeaderLen + 6, 0)

        // DNS header: QR=1, RD copied, RA=1, RCODE=3 (NXDOMAIN)
        val dnsStart = ipHeaderLen + UDP_HEADER_LEN
        val queryFlags = readU16(queryPacket, parsed.dnsOffset + 2)
        val rdFlag = queryFlags and 0x0100
        val responseFlags = 0x8000 or rdFlag or 0x0080 or 0x0003
        writeU16(response, dnsStart, parsed.transactionId)
        writeU16(response, dnsStart + 2, responseFlags)
        writeU16(response, dnsStart + 4, 1) // QDCOUNT
        writeU16(response, dnsStart + 6, 0) // ANCOUNT
        writeU16(response, dnsStart + 8, 0) // NSCOUNT
        writeU16(response, dnsStart + 10, 0) // ARCOUNT

        questionBytes.copyInto(response, destinationOffset = dnsStart + DNS_HEADER_LEN)
        return response
    }

    private fun parseDomainName(
        packet: ByteArray,
        dnsOffset: Int,
        startOffset: Int,
        dnsLimit: Int,
    ): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var offset = startOffset
        var nextOffsetAfterName = -1
        var totalChars = 0
        var jumps = 0

        while (true) {
            if (offset >= dnsLimit) return null
            val lengthByte = packet[offset].toInt() and 0xFF

            if (lengthByte == 0) {
                if (nextOffsetAfterName == -1) {
                    nextOffsetAfterName = offset + 1
                }
                break
            }

            // DNS compression pointer (top two bits = 11)
            if ((lengthByte and 0xC0) == 0xC0) {
                if (offset + 1 >= dnsLimit) return null
                if (++jumps > MAX_COMPRESSION_JUMPS) return null
                val pointer = ((lengthByte and 0x3F) shl 8) or (packet[offset + 1].toInt() and 0xFF)
                val target = dnsOffset + pointer
                // Reject forward or out-of-bounds pointers to prevent infinite loops.
                if (target < dnsOffset + DNS_HEADER_LEN || target >= offset || target >= dnsLimit) {
                    return null
                }
                if (nextOffsetAfterName == -1) {
                    nextOffsetAfterName = offset + 2
                }
                offset = target
                continue
            }

            // Reserved label bits (01 or 10) are invalid in RFC 1035.
            if ((lengthByte and 0xC0) != 0) return null
            if (lengthByte > 63 || offset + 1 + lengthByte > dnsLimit) return null

            val label = String(packet, offset + 1, lengthByte, Charsets.US_ASCII)
            totalChars += label.length + if (labels.isNotEmpty()) 1 else 0
            if (totalChars > MAX_DOMAIN_LENGTH) return null
            labels += label
            offset += 1 + lengthByte
        }

        if (labels.isEmpty() || nextOffsetAfterName == -1) return null
        return labels.joinToString(".") to nextOffsetAfterName
    }

    internal fun computeIpv4Checksum(packet: ByteArray, headerLen: Int): Int {
        var sum = 0
        var i = 0
        while (i < headerLen) {
            if (i != 10) {
                sum += readU16(packet, i)
            }
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    internal fun readU16(buffer: ByteArray, offset: Int): Int {
        return ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)
    }

    private fun writeU16(buffer: ByteArray, offset: Int, value: Int) {
        buffer[offset] = ((value ushr 8) and 0xFF).toByte()
        buffer[offset + 1] = (value and 0xFF).toByte()
    }
}
