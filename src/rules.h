#pragma once

#include <cstdint>
#include <vector>
#include <optional>

using Packet = std::vector<uint8_t>;
using Seid = uint32_t;
using Teid = uint32_t;
using Ip = uint32_t;

constexpr Ip ip(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    return (a << 24) | (b << 16) | (c << 8) | d;
}

enum class Interface { Core, Access };
enum class Destination { Core, Access, Drop, Buffer };
enum class Action { Forward, Drop, Buffer };

struct Pdr {
    uint32_t id;
    Interface source;
    Ip ueIp;
    uint8_t qfi;
    uint32_t farId;
    uint32_t qerId = 0;
    uint32_t urrId = 0;
};

struct Tunnel {
    Ip source;
    Ip destination;
    Teid remoteTeid;
};

struct Far {
    uint32_t id;
    Action action;
    Interface destination = Interface::Core;
    uint8_t tos = 0;
    std::optional<Tunnel> tunnel = std::nullopt;
    uint32_t barId = 0;
    bool notify = false;  // NOCP
};

struct Bar {
    uint32_t id;
    uint32_t bufferSize;
};

struct Qer {
    uint32_t id;
    uint8_t qfi;
};

struct Urr {
    uint32_t id;
    uint32_t volumeThreshold = 0;
    uint32_t volumeQuota = 0;
    uint32_t quotaFarId = 0;
    bool volth = false;
    bool volqu = false;
};

struct SessionParams {
    Teid localTeid;
    std::vector<Pdr> pdrs;
    std::vector<Far> fars;
    std::vector<Bar> bars;
    std::vector<Qer> qers;
    std::vector<Urr> urrs;
};
