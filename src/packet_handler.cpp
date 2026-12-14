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
        if (pdr.source == Interface::Core) {
            if (!dlAddresses.insert(pdr.ueIp).second) {
                return false;
            }
        } else if (pdr.qfi > 63 || !ulFlows.insert(pdr.qfi).second) {
            return false;
        }

        const auto* far = findRule(params.fars, pdr.farId);
        const auto* urr = findRule(params.urrs, pdr.urrId);
        const auto* qer = findRule(params.qers, pdr.qerId);
        if (!far || (pdr.urrId && !urr) || (pdr.qerId && !qer)) {
            return false;
        }
        const auto* quotaFar = urr ? findRule(params.fars, urr->quotaFarId) : nullptr;
        if ((far->tunnel || (quotaFar && quotaFar->tunnel)) && (!qer || qer->qfi > 63)) {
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
        for (const auto& existing : session.params.pdrs) {
            if (existing.source != Interface::Core) {
                continue;
            }
            for (const auto& pdr : params.pdrs) {
                if (pdr.source == Interface::Core && existing.ueIp == pdr.ueIp) {
                    return std::nullopt;
                }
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
        for (const auto& pdr : session.params.pdrs) {
            if (pdr.source == Interface::Core && pdr.ueIp == address) {
                return process(seid, session, pdr, packet);
            }
        }
    }
    return drop;
}

Result PacketHandler::process(Seid seid, Session& session, const Pdr& pdr, Packet& packet) {
    const auto& params = session.params;
    const auto* urr = findRule(params.urrs, pdr.urrId);
    uint32_t farId = pdr.farId;
    // Последний разрешённый пакет ещё проходит по исходному FAR.
    if (urr && urr->volumeQuota && session.counters[urr->id] >= urr->volumeQuota) {
        farId = urr->quotaFarId;
    }

    const auto* far = findRule(params.fars, farId);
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
        if (far->notify) {
            smf.onDlDataReport(seid, pdr.id);
        }
        return {Destination::Buffer, {}};
    }

    headers::setTos(packet, far->tos);
    if (far->tunnel) {
        const auto* qer = findRule(params.qers, pdr.qerId);
        if (!headers::wrapDl(packet, *far->tunnel, qer->qfi)) {
            return drop;
        }
    }
    auto dst = far->destination == Interface::Core ? Destination::Core : Destination::Access;
    if (urr) {
        reportUsage(seid, *urr, ++session.counters[urr->id]);
    }
    return {dst, std::move(packet)};
}

void PacketHandler::reportUsage(Seid seid, const Urr& urr, uint64_t count) {
    if (urr.volth && count == urr.volumeThreshold) {
        smf.onUsageReport(seid, urr.id, Trigger::Volth, count);
    }
    if (urr.volqu && count == urr.volumeQuota) {
        smf.onUsageReport(seid, urr.id, Trigger::Volqu, count);
    }
}
