#pragma once

#include "rules.h"

#include <map>
#include <utility>

enum class Trigger { Volth, Volqu };

class ISmf {
public:
    virtual ~ISmf() = default;
    virtual void onDlDataReport(Seid seid, uint32_t pdrId) = 0;
    virtual void onUsageReport(Seid seid, uint32_t urrId, Trigger trigger,
                               uint64_t bytes) = 0;
};

using Result = std::pair<Destination, Packet>;

class PacketHandler {
public:
    explicit PacketHandler(ISmf& smf) : smf(smf) {}

    std::optional<Seid> createSession(SessionParams params);
    bool releaseSession(Seid seid);
    Result handleUlPacket(Packet packet);
    Result handleDlPacket(Packet packet);

private:
    struct Session {
        SessionParams params;
        std::map<uint32_t, std::vector<Packet>> buffers;
        std::map<uint32_t, uint64_t> usageBytes;
    };

    ISmf& smf;
    Seid nextSeid = 1;
    std::map<Seid, Session> sessions;

    Result process(Seid seid, Session& session, const Pdr& pdr, Packet& packet);
    void recordUsage(Seid seid, Session& session, Urr urr, uint64_t packetBytes);
};
