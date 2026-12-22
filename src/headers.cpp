#include "headers.h"

#include <cstddef>

namespace headers {
namespace {
constexpr size_t ipv4Size = 20;
constexpr uint8_t udpProtocol = 17;
constexpr uint8_t gtpWithExtensions = 0x34;
constexpr uint8_t gtpFlagsMask = 0xf4;
constexpr size_t udpSize = 8;
constexpr size_t gtpSize = 8;
constexpr size_t gtpWithOptionsSize = gtpSize + 4;
constexpr uint16_t gtpPort = 2152;
constexpr uint8_t sessionContainer = 0x85;
constexpr uint8_t gPdu = 0xff;

uint16_t read16(const Packet& packet, size_t i) {
    return (packet[i] << 8) | packet[i + 1];
}

uint32_t read32(const Packet& packet, size_t i) {
    return (uint32_t(read16(packet, i)) << 16) | read16(packet, i + 2);
}

void write16(Packet& packet, size_t i, uint16_t value) {
    packet[i] = value >> 8;
    packet[i + 1] = value & 0xff;
}

void write32(Packet& packet, size_t i, uint32_t value) {
    write16(packet, i, value >> 16);
    write16(packet, i + 2, value & 0xffff);
}

size_t ipHeaderSize(const Packet& packet) {
    return (packet[0] & 0x0f) * 4;
}

void updateChecksum(Packet& packet) {
    write16(packet, 10, 0);
    uint32_t sum = 0;
    for (size_t i = 0; i < ipHeaderSize(packet); i += 2) {
        sum += read16(packet, i);
    }
    while (sum > 0xffff) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    write16(packet, 10, ~sum);
}
}

bool validIpv4(const Packet& packet) {
    return packet.size() >= ipv4Size && (packet[0] >> 4) == 4 && ipHeaderSize(packet) >= ipv4Size &&
           ipHeaderSize(packet) <= packet.size() && read16(packet, 2) == packet.size();
}

Ip destination(const Packet& packet) {
    return read32(packet, 16);
}

void setTos(Packet& packet, uint8_t tos) {
    packet[1] = tos;
    updateChecksum(packet);
}

namespace {
bool validUdpPacket(const Packet& packet) {
    if (!validIpv4(packet) || packet[9] != udpProtocol) {
        return false;
    }

    bool fragmented = (read16(packet, 6) & 0x3fff) != 0;
    size_t udp = ipHeaderSize(packet);
    if (fragmented || packet.size() < udp + udpSize) {
        return false;
    }
    return read16(packet, udp + 2) == gtpPort && read16(packet, udp + 4) == packet.size() - udp;
}

bool readExtensions(const Packet& packet, size_t& pos, uint8_t& qfi) {
    uint8_t type = packet[pos - 1];
    bool foundQfi = false;

    while (type != 0) {
        if (pos >= packet.size()) {
            return false;
        }
        size_t length = packet[pos] * 4;
        if (length == 0 || pos + length > packet.size()) {
            return false;
        }

        bool uplink = (packet[pos + 1] >> 4) == 1;
        if (type == sessionContainer && uplink) {
            qfi = packet[pos + 2] & 0x3f;
            foundQfi = true;
        }
        pos += length;
        type = packet[pos - 1];
    }
    return foundQfi;
}
}

bool unpackUl(Packet& packet, Teid& teid, uint8_t& qfi) {
    size_t gtp = 0;
    if (!packet.empty() && (packet[0] >> 4) == 4) {
        if (!validUdpPacket(packet)) {
            return false;
        }
        gtp = ipHeaderSize(packet) + udpSize;
    }

    size_t payload = gtp + gtpWithOptionsSize;
    if (packet.size() < payload) {
        return false;
    }
    if ((packet[gtp] & gtpFlagsMask) != gtpWithExtensions || packet[gtp + 1] != gPdu ||
        read16(packet, gtp + 2) != packet.size() - gtp - gtpSize) {
        return false;
    }
    if (!readExtensions(packet, payload, qfi)) {
        return false;
    }

    teid = read32(packet, gtp + 4);
    packet.erase(packet.begin(), packet.begin() + payload);
    return validIpv4(packet);
}

bool wrapDl(Packet& packet, const Tunnel& tunnel, uint8_t qfi) {
    constexpr size_t udp = ipv4Size;
    constexpr size_t gtp = udp + udpSize;
    constexpr size_t container = gtp + gtpWithOptionsSize;
    constexpr size_t headerSize = container + 4;
    if (packet.size() + headerSize > 65535) {
        return false;
    }
    packet.insert(packet.begin(), headerSize, 0);

    packet[0] = 0x45;
    write16(packet, 2, packet.size());
    packet[8] = 64;
    packet[9] = udpProtocol;
    write32(packet, 12, tunnel.source);
    write32(packet, 16, tunnel.destination);
    updateChecksum(packet);

    write16(packet, udp, gtpPort);
    write16(packet, udp + 2, gtpPort);
    write16(packet, udp + 4, packet.size() - udp);

    packet[gtp] = gtpWithExtensions;
    packet[gtp + 1] = gPdu;
    write16(packet, gtp + 2, packet.size() - gtp - gtpSize);
    write32(packet, gtp + 4, tunnel.remoteTeid);
    packet[container - 1] = sessionContainer;
    packet[container] = 1;
    packet[container + 2] = qfi;
    return true;
}
}
