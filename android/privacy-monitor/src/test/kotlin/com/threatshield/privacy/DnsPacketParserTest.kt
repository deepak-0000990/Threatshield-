package com.threatshield.privacy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsPacketParserTest {

    private fun encodeDomain(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (label in domain.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
        return out.toByteArray()
    }

    private fun buildIpv4UdpDnsQuery(
        domain: String,
        protocol: Int = 17,
        destPort: Int = 53,
        txId: Int = 0x1234,
        flags: Int = 0x0100, // RD=1, QR=0
        customQnameBytes: ByteArray? = null,
    ): ByteArray {
        val qname = customQnameBytes ?: encodeDomain(domain)
        val dnsPayload = ByteArrayOutputStream().apply {
            // DNS Header (12 bytes)
            write((txId ushr 8) and 0xFF)
            write(txId and 0xFF)
            write((flags ushr 8) and 0xFF)
            write(flags and 0xFF)
            write(0); write(1) // QDCOUNT = 1
            write(0); write(0) // ANCOUNT
            write(0); write(0) // NSCOUNT
            write(0); write(0) // ARCOUNT
            // Question section
            write(qname)
            write(0); write(1) // QTYPE = A
            write(0); write(1) // QCLASS = IN
        }.toByteArray()

        val udpLen = 8 + dnsPayload.size
        val totalLen = 20 + udpLen
        val packet = ByteArray(totalLen)
        packet[0] = 0x45.toByte()
        packet[2] = ((totalLen ushr 8) and 0xFF).toByte()
        packet[3] = (totalLen and 0xFF).toByte()
        packet[8] = 64.toByte()
        packet[9] = protocol.toByte()
        // Src IP 10.88.0.2 -> Dst IP 10.88.0.1
        packet[12] = 10; packet[13] = 88; packet[14] = 0; packet[15] = 2
        packet[16] = 10; packet[17] = 88; packet[18] = 0; packet[19] = 1
        // UDP src port 54321 -> dst port
        packet[20] = (54321 ushr 8).toByte(); packet[21] = (54321 and 0xFF).toByte()
        packet[22] = ((destPort ushr 8) and 0xFF).toByte(); packet[23] = (destPort and 0xFF).toByte()
        packet[24] = ((udpLen ushr 8) and 0xFF).toByte(); packet[25] = (udpLen and 0xFF).toByte()
        dnsPayload.copyInto(packet, destinationOffset = 28)
        return packet
    }

    @Test
    fun parsesValidIpv4UdpDnsQueryAndNormalizesDomain() {
        val packet = buildIpv4UdpDnsQuery("Bad-Phish.Example")
        val parsed = DnsPacketParser.parseQuery(packet)

        assertNotNull(parsed)
        assertEquals(0x1234, parsed!!.transactionId)
        assertEquals("bad-phish.example", parsed.domain)
        assertEquals(1, parsed.qtype)
        assertEquals(1, parsed.qclass)
        assertEquals(54321, parsed.sourcePort)
        assertEquals(53, parsed.destinationPort)
    }

    @Test
    fun rejectsNonUdpNonPort53DnsResponsesAndTruncatedPackets() {
        assertNull(DnsPacketParser.parseQuery(buildIpv4UdpDnsQuery("safe.example", protocol = 6)))
        assertNull(DnsPacketParser.parseQuery(buildIpv4UdpDnsQuery("safe.example", destPort = 443)))
        assertNull(DnsPacketParser.parseQuery(buildIpv4UdpDnsQuery("safe.example", flags = 0x8180)))
        assertNull(DnsPacketParser.parseQuery(byteArrayOf(0x45, 0x00, 0x00, 0x10)))
    }

    @Test
    fun rejectsCompressionPointerLoopAndOutOfBoundsLabel() {
        // Pointer at offset 12 pointing back to offset 12 (self-loop)
        val selfLoop = byteArrayOf(0xC0.toByte(), 0x0C.toByte())
        assertNull(DnsPacketParser.parseQuery(buildIpv4UdpDnsQuery("", customQnameBytes = selfLoop)))

        // Pointer out of bounds
        val oobPointer = byteArrayOf(0xC0.toByte(), 0xFF.toByte())
        assertNull(DnsPacketParser.parseQuery(buildIpv4UdpDnsQuery("", customQnameBytes = oobPointer)))
    }

    @Test
    fun buildsValidNxdomainResponseWithSwappedEndpoints() {
        val query = buildIpv4UdpDnsQuery("blocked.example", txId = 0xABCD, flags = 0x0100)
        val parsed = DnsPacketParser.parseQuery(query)!!
        val response = DnsPacketParser.buildNxdomainResponse(query, parsed)

        // Swapped IPs: 10.88.0.1 -> 10.88.0.2
        assertEquals(10.toByte(), response[12])
        assertEquals(1.toByte(), response[15])
        assertEquals(10.toByte(), response[16])
        assertEquals(2.toByte(), response[19])

        // Swapped ports: 53 -> 54321
        assertEquals(53, DnsPacketParser.readU16(response, 20))
        assertEquals(54321, DnsPacketParser.readU16(response, 22))

        // DNS flags: QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN)
        val txId = DnsPacketParser.readU16(response, 28)
        val dnsFlags = DnsPacketParser.readU16(response, 30)
        assertEquals(0xABCD, txId)
        assertTrue((dnsFlags and 0x8000) != 0)
        assertTrue((dnsFlags and 0x0100) != 0)
        assertTrue((dnsFlags and 0x0080) != 0)
        assertEquals(3, dnsFlags and 0x000F)

        // Verify IPv4 header checksum matches recomputed value
        val headerChecksum = DnsPacketParser.readU16(response, 10)
        assertEquals(headerChecksum, DnsPacketParser.computeIpv4Checksum(response, 20))
    }
}
