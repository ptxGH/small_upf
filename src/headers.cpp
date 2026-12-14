#include "headers.h"

#include <cstddef>

namespace headers {
namespace {
constexpr size_t udpSize = 8;
constexpr size_t gtpSize = 8;
constexpr uint16_t gtpPort = 2152;
constexpr uint8_t sessionContainer = 0x85;
constexpr uint8_t gPdu = 0xff;

uint16_t read16(const Packet& p, size_t i) {
    return (p[i] << 8) | p[i + 1];
}

uint32_t read32(const Packet& p, size_t i) {
    return (uint32_t(read16(p, i)) << 16) | read16(p, i + 2);
}

void write16(Packet& p, size_t i, uint16_t value) {
    p[i] = value >> 8;
    p[i + 1] = value & 0xff;
}

void write32(Packet& p, size_t i, uint32_t value) {
    write16(p, i, value >> 16);
    write16(p, i + 2, value & 0xffff);
}

size_t ipSize(const Packet& p) {
    return (p[0] & 0x0f) * 4;
}

void updateChecksum(Packet& p) {
    write16(p, 10, 0);
    uint32_t sum = 0;
    for (size_t i = 0; i < ipSize(p); i += 2) {
        sum += read16(p, i);
    }
    while (sum > 0xffff) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    write16(p, 10, ~sum);
}
}

bool validIpv4(const Packet& p) {
    return p.size() >= 20 && (p[0] >> 4) == 4 && ipSize(p) >= 20 &&
           ipSize(p) <= p.size() && read16(p, 2) == p.size();
}

Ip destination(const Packet& p) {
    return read32(p, 16);
}

void setTos(Packet& p, uint8_t tos) {
    p[1] = tos;
    updateChecksum(p);
}

bool unpackUl(Packet& p, Teid& teid, uint8_t& qfi) {
    // На входе может быть как целая IPv4-датаграмма, так и полезная нагрузка UDP.
    size_t gtp = 0;
    if (!p.empty() && (p[0] >> 4) == 4) {
        if (!validIpv4(p) || p[9] != 17 || (read16(p, 6) & 0x3fff) != 0) {
            return false;
        }
        const size_t udp = ipSize(p);
        gtp = udp + udpSize;
        if (p.size() < gtp || read16(p, udp + 2) != gtpPort ||
            read16(p, udp + 4) != p.size() - udp) {
            return false;
        }
    }
    if (p.size() < gtp + gtpSize + 4) {
        return false;
    }

    // GTPv1, PT = 1, E = 1. Поля S и PN не используем.
    if ((p[gtp] & 0xf4) != 0x34 || p[gtp + 1] != gPdu ||
        read16(p, gtp + 2) != p.size() - gtp - gtpSize) {
        return false;
    }
    teid = read32(p, gtp + 4);

    uint8_t type = p[gtp + 11];
    size_t pos = gtp + 12;
    bool foundQfi = false;
    while (type != 0) {
        if (pos >= p.size()) {
            return false;
        }
        // Длина расширения задана в четырёхбайтовых словах.
        size_t length = p[pos] * 4;
        if (length == 0 || pos + length > p.size()) {
            return false;
        }
        if (type == sessionContainer && (p[pos + 1] >> 4) == 1) {
            qfi = p[pos + 2] & 0x3f;
            foundQfi = true;
        }
        pos += length;
        type = p[pos - 1];
    }
    if (!foundQfi) {
        return false;
    }
    p.erase(p.begin(), p.begin() + pos);
    return validIpv4(p);
}

bool wrapDl(Packet& p, const Tunnel& tunnel, uint8_t qfi) {
    constexpr size_t udp = 20;
    constexpr size_t gtp = udp + udpSize;
    constexpr size_t container = gtp + gtpSize + 4;
    constexpr size_t headerSize = container + 4;
    if (p.size() + headerSize > 65535) {
        return false;
    }
    p.insert(p.begin(), headerSize, 0);

    p[0] = 0x45;
    write16(p, 2, p.size());
    p[8] = 64;
    p[9] = 17;
    write32(p, 12, tunnel.source);
    write32(p, 16, tunnel.destination);
    updateChecksum(p);

    write16(p, udp, gtpPort);
    write16(p, udp + 2, gtpPort);
    write16(p, udp + 4, p.size() - udp);

    p[gtp] = 0x34;
    p[gtp + 1] = gPdu;
    write16(p, gtp + 2, p.size() - gtp - gtpSize);
    write32(p, gtp + 4, tunnel.remoteTeid);
    p[gtp + 11] = sessionContainer;
    p[container] = 1;
    p[container + 1] = 0;  // DL PDU Session Information
    p[container + 2] = qfi;
    return true;
}
}
