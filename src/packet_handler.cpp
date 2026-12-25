#include "packet_handler.h"
#include "headers.h"

#include <set>

namespace {
const Result drop{Destination::Drop, {}};

template<class Rule>
const Rule* findRule(const std::vector<Rule>& rules, uint32_t id) {
    for (const auto& rule : rules) {
        if (rule.id == id) {
            return &rule;
        }
    }
    return nullptr;
}

template<class Rule>
bool validIds(const std::vector<Rule>& rules) {
    std::set<uint32_t> ids;
    for (const auto& rule : rules) {
        if (rule.id == 0 || !ids.insert(rule.id).second) {
            return false;
        }
    }
    return true;
}

const Pdr* findDlRule(const SessionParams& params, Ip address) {
    for (const auto& pdr : params.pdrs) {
        if (pdr.source == Interface::Core && pdr.ueIp == address) {
            return &pdr;
        }
    }
    return nullptr;
}

bool validLinks(const SessionParams& params, const Pdr& pdr) {
    const Far* far = findRule(params.fars, pdr.farId);
    const Urr* urr = findRule(params.urrs, pdr.urrId);
    const Qer* qer = findRule(params.qers, pdr.qerId);

    if (!far || (pdr.urrId && !urr) || (pdr.qerId && !qer)) {
        return false;
    }

    bool needsQfi = far->tunnel.has_value();
    if (urr && urr->quotaFarId) {
        const Far* afterQuota = findRule(params.fars, urr->quotaFarId);
        if (!afterQuota) {
            return false;
        }
        needsQfi = needsQfi || afterQuota->tunnel.has_value();
    }
    return !needsQfi || (qer && qer->qfi <= 63);
}

bool validRules(const SessionParams& params) {
    if (params.pdrs.empty() || !validIds(params.pdrs) || !validIds(params.fars) ||
        !validIds(params.bars) || !validIds(params.qers) || !validIds(params.urrs)) {
        return false;
    }
    for (const auto& far : params.fars) {
        if (far.action == Action::Buffer && !findRule(params.bars, far.barId)) {
            return false;
        }
    }
    for (const auto& urr : params.urrs) {
        if (urr.quotaFarId && !findRule(params.fars, urr.quotaFarId)) {
            return false;
        }
    }

    std::set<Ip> dlAddresses;
    std::set<uint8_t> ulFlows;
    for (const auto& pdr : params.pdrs) {
        if (!validLinks(params, pdr)) {
            return false;
        }
        if (pdr.source == Interface::Core) {
            if (!dlAddresses.insert(pdr.ueIp).second) {
                return false;
            }
        } else if (pdr.qfi > 63 || !ulFlows.insert(pdr.qfi).second) {
            return false;
        }
    }
    return true;
}
}

std::optional<Seid> PacketHandler::createSession(SessionParams params) {
    if (!validRules(params)) {
        return std::nullopt;
    }
    for (const auto& [seid, session] : sessions) {
        if (session.params.localTeid == params.localTeid) {
            return std::nullopt;
        }
        for (const auto& pdr : params.pdrs) {
            if (pdr.source == Interface::Core && findDlRule(session.params, pdr.ueIp)) {
                return std::nullopt;
            }
        }
    }

    Seid seid = nextSeid++;
    sessions.emplace(seid, Session{std::move(params), {}, {}});
    return seid;
}

bool PacketHandler::releaseSession(Seid seid) {
    return sessions.erase(seid) == 1;
}

Result PacketHandler::handleUlPacket(Packet packet) {
    Teid teid;
    uint8_t qfi;
    if (!headers::unpackUl(packet, teid, qfi)) {
        return drop;
    }
    for (auto& [seid, session] : sessions) {
        if (session.params.localTeid != teid) {
            continue;
        }
        for (const auto& pdr : session.params.pdrs) {
            if (pdr.source == Interface::Access && pdr.qfi == qfi) {
                return process(seid, session, pdr, packet);
            }
        }
    }
    return drop;
}

Result PacketHandler::handleDlPacket(Packet packet) {
    if (!headers::validIpv4(packet)) {
        return drop;
    }
    Ip address = headers::destination(packet);
    for (auto& [seid, session] : sessions) {
        const Pdr* pdr = findDlRule(session.params, address);
        if (pdr) {
            return process(seid, session, *pdr, packet);
        }
    }
    return drop;
}

Result PacketHandler::process(Seid seid, Session& session, const Pdr& pdr, Packet& packet) {
    const auto& params = session.params;
    const auto* urr = findRule(params.urrs, pdr.urrId);
    const auto* far = findRule(params.fars, pdr.farId);
    if (!far || far->action == Action::Drop) {
        return drop;
    }
    if (far->action == Action::Buffer) {
        const auto* bar = findRule(params.bars, far->barId);
        auto& buffer = session.buffers[bar->id];
        if (buffer.size() >= bar->bufferSize) {
            return drop;
        }
        buffer.push_back(std::move(packet));
        if (pdr.source == Interface::Core && far->notify) {
            smf.onDlDataReport(seid, pdr.id);
        }
        return {Destination::Buffer, {}};
    }

    const auto innerBytes = packet.size();
    headers::setTos(packet, far->tos);
    if (far->tunnel) {
        const auto* qer = findRule(params.qers, pdr.qerId);
        if (!headers::wrapDl(packet, *far->tunnel, qer->qfi)) {
            return drop;
        }
    }
    Interface destination = far->destination;
    if (urr) {
        recordUsage(seid, session, *urr, innerBytes);
    }
    if (destination == Interface::Core) {
        return {Destination::Core, std::move(packet)};
    }
    return {Destination::Access, std::move(packet)};
}

void PacketHandler::recordUsage(Seid seid, Session& session, Urr urr, uint64_t packetBytes) {
    const auto previous = session.usageBytes[urr.id];
    const auto bytes = previous + packetBytes;
    session.usageBytes[urr.id] = bytes;

    const bool quotaReached = previous < urr.volumeQuota && bytes >= urr.volumeQuota;
    if (quotaReached) {
        for (auto& pdr : session.params.pdrs) {
            if (pdr.urrId == urr.id) {
                pdr.farId = urr.quotaFarId;
            }
        }
    }

    if (urr.volth && previous < urr.volumeThreshold && bytes >= urr.volumeThreshold) {
        smf.onUsageReport(seid, urr.id, Trigger::Volth, bytes);
    }
    if (urr.volqu && quotaReached) {
        smf.onUsageReport(seid, urr.id, Trigger::Volqu, bytes);
    }
}
