#include "packet_handler.h"

#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>

namespace {
void check(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

Packet readPacket(const char* path) {
    std::ifstream input(path, std::ios::binary);
    check(input.is_open(), path);
    return Packet(std::istreambuf_iterator<char>(input), {});
}

struct Smf : ISmf {
    std::vector<uint32_t> notifications;
    std::vector<Trigger> reports;
    std::vector<uint64_t> counts;

    void onDlDataReport(Seid seid, uint32_t pdrId) override {
        check(seid == 1, "Wrong session in data report");
        notifications.push_back(pdrId);
    }

    void onUsageReport(Seid seid, uint32_t urrId, Trigger trigger, uint64_t count) override {
        check(seid == 1 && urrId == 7, "Wrong session or URR in usage report");
        reports.push_back(trigger);
        counts.push_back(count);
    }
};

SessionParams session() {
    SessionParams params{};
    params.localTeid = 100;
    params.pdrs = {
        {1, Interface::Access, 0, 9, 1},
        {2, Interface::Core, ip(10, 0, 0, 2), 0, 2, 5}
    };
    Far dl{2, Action::Forward, Interface::Access, 0x28};
    dl.tunnel = Tunnel{ip(192, 0, 2, 1), ip(192, 0, 2, 2), 200};
    params.fars = {{1, Action::Forward, Interface::Core, 0x20}, dl};
    params.qers = {{5, 11}};
    return params;
}

void uplink() {
    Smf smf;
    PacketHandler handler(smf);
    handler.createSession(session());
    auto ul = readPacket("examples/ul.bin");
    auto [dst, packet] = handler.handleUlPacket(ul);
    check(dst == Destination::Core && packet.size() == ul.size() - 44, "UL decapsulation");
    check(packet[1] == 0x20 && packet[12] == 10 && packet.back() == 'o', "UL inner IPv4");

    ul[35] = 101;
    check(handler.handleUlPacket(ul).first == Destination::Drop, "Unknown TEID");
    ul[35] = 100;
    ul[42] = 8;
    check(handler.handleUlPacket(ul).first == Destination::Drop, "Unknown QFI");
}

void downlink() {
    Smf smf;
    PacketHandler handler(smf);
    auto seid = handler.createSession(session());
    check(seid.has_value(), "Create session");
    auto dl = readPacket("examples/dl.bin");
    auto [dst, packet] = handler.handleDlPacket(dl);
    check(dst == Destination::Access && packet.size() == dl.size() + 44, "DL encapsulation");
    check(packet[9] == 17 && packet[16] == 192 && packet[19] == 2, "DL outer IPv4");
    check(packet[22] == 0x08 && packet[23] == 0x68, "UDP port 2152");
    check(packet[28] == 0x34 && packet[29] == 0xff && packet[35] == 200, "DL GTP-U");
    check(packet[39] == 0x85 && packet[40] == 1 && packet[41] == 0 &&
          packet[42] == 11 && packet[43] == 0, "DL PDU Session Container");
    check(packet[45] == 0x28 && packet.back() == 'o', "DL inner IPv4");

    dl[19] = 3;
    check(handler.handleDlPacket(dl).first == Destination::Drop, "Unknown UE address");
    dl[19] = 2;
    check(handler.releaseSession(*seid), "Release session");
    check(handler.handleDlPacket(dl).first == Destination::Drop, "Session removed");
}

void dropAction() {
    Smf smf;
    PacketHandler handler(smf);
    auto params = session();
    params.fars[0].action = Action::Drop;
    handler.createSession(params);
    auto [dst, packet] = handler.handleUlPacket(readPacket("examples/ul.bin"));
    check(dst == Destination::Drop && packet.empty(), "FAR DROP");
}

void buffering() {
    Smf smf;
    PacketHandler handler(smf);
    auto params = session();
    Far buffer{2, Action::Buffer};
    buffer.barId = 3;
    buffer.notify = true;
    params.fars[1] = buffer;
    params.bars = {{3, 1}};
    params.pdrs[1].urrId = 7;
    params.urrs = {{7, 1, 1, 0, true, true}};
    handler.createSession(params);

    auto dl = readPacket("examples/dl.bin");
    auto first = handler.handleDlPacket(dl);
    check(first.first == Destination::Buffer && first.second.empty(), "BUFF");
    check(smf.notifications == std::vector<uint32_t>{2}, "NOCP");
    check(handler.handleDlPacket(dl).first == Destination::Drop, "BAR packet limit");
    check(smf.reports.empty(), "Only forwarded packets count");
}

void quota(uint32_t quotaFarId) {
    Smf smf;
    PacketHandler handler(smf);
    auto params = session();
    params.pdrs[0].urrId = 7;
    params.urrs = {{7, 1, 2, quotaFarId, true, true}};
    params.fars.push_back({3, Action::Forward, Interface::Core, 0x40});
    handler.createSession(params);

    auto ul = readPacket("examples/ul.bin");
    check(handler.handleUlPacket(ul).first == Destination::Core, "First packet");
    check(handler.handleUlPacket(ul).first == Destination::Core, "Last packet within quota");
    auto [dst, packet] = handler.handleUlPacket(ul);
    if (quotaFarId == 0) {
        check(dst == Destination::Drop && packet.empty(), "Drop after quota");
    } else {
        check(dst == Destination::Core && packet.at(1) == 0x40, "Switch FAR after quota");
    }
    check(smf.reports == std::vector<Trigger>{Trigger::Volth, Trigger::Volqu}, "URR triggers");
    check(smf.counts == std::vector<uint64_t>{1, 2}, "URR packet counts");
}
}

int main() {
    try {
        uplink();
        downlink();
        dropAction();
        buffering();
        quota(0);
        quota(3);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
