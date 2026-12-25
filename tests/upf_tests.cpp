#include "packet_handler.h"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>

void check(bool ok, const char* message) {
    if (!ok) {
        std::cerr << "Failed: " << message << '\n';
        std::exit(1);
    }
}

Packet readPacket(const char* path) {
    std::ifstream file(path, std::ios::binary);
    check(file.is_open(), path);
    return Packet(std::istreambuf_iterator<char>(file), {});
}

struct TestSmf : ISmf {
    int notifications = 0;
    int reports = 0;

    void onDlDataReport(Seid seid, uint32_t pdrId) override {
        check(seid == 1 && pdrId == 2, "DL report IDs");
        ++notifications;
    }

    void onUsageReport(Seid seid, uint32_t urrId, Trigger trigger, uint64_t bytes) override {
        check(seid == 1 && urrId == 7, "Usage report IDs");
        ++reports;
        if (reports == 1) {
            check(trigger == Trigger::Volth && bytes == 33, "VOLTH: inner UL bytes");
        } else {
            check(trigger == Trigger::Volqu && bytes == 66, "VOLQU: inner UL and DL bytes");
        }
    }
};

SessionParams session() {
    SessionParams params{};
    params.localTeid = 100;
    params.pdrs = {
        {1, Interface::Access, 0, 9, 1},
        {2, Interface::Core, ip(10, 0, 0, 2), 0, 2, 5}
    };
    Far ul{1, Action::Forward, Interface::Core, 0x20};
    Far dl{2, Action::Forward, Interface::Access, 0x28};
    dl.tunnel = Tunnel{ip(192, 0, 2, 1), ip(192, 0, 2, 2), 200};
    params.fars = {ul, dl};
    params.qers = {{5, 11}};
    return params;
}

void testForwarding(Packet ul, Packet dl) {
    TestSmf smf;
    PacketHandler handler(smf);
    auto seid = handler.createSession(session());
    check(seid.has_value(), "Create session");

    auto [up, inner] = handler.handleUlPacket(ul);
    check(up == Destination::Core && inner.size() == ul.size() - 44, "UL decapsulation");
    check(inner.at(1) == 0x20 && inner.at(12) == 10 && inner.back() == 'o', "UL IPv4");

    auto [down, outer] = handler.handleDlPacket(dl);
    check(down == Destination::Access && outer.size() == dl.size() + 44, "DL encapsulation");
    check(outer[9] == 17 && outer[16] == 192 && outer[19] == 2, "Outer IPv4");
    check(outer[22] == 0x08 && outer[23] == 0x68, "UDP port 2152");
    check(outer[28] == 0x34 && outer[29] == 0xff && outer[35] == 200, "GTP-U");
    check(outer[39] == 0x85 && outer[40] == 1 && outer[41] == 0, "DL container");
    check(outer[42] == 11 && outer[43] == 0, "DL QFI");
    check(outer.at(45) == 0x28 && outer.back() == 'o', "DL inner IPv4");

    ul.at(35) = 101;
    check(handler.handleUlPacket(ul).first == Destination::Drop, "Unknown TEID");
    ul[35] = 100;
    ul.at(42) = 8;
    check(handler.handleUlPacket(ul).first == Destination::Drop, "Unknown QFI");
    dl.at(19) = 3;
    check(handler.handleDlPacket(dl).first == Destination::Drop, "Unknown UE");
    dl[19] = 2;

    check(handler.releaseSession(*seid), "Release session");
    check(handler.handleDlPacket(dl).first == Destination::Drop, "Session removed");
}

void testDropAndBuffer(const Packet& ul, const Packet& dl) {
    TestSmf smf;
    PacketHandler handler(smf);
    auto params = session();
    params.fars[0].action = Action::Drop;
    Far buffer{2, Action::Buffer};
    buffer.barId = 3;
    buffer.notify = true;
    params.fars[1] = buffer;
    params.bars = {{3, 1}};
    params.pdrs[1].urrId = 7;
    params.urrs = {{7, 1, 1, 0, true, true}};
    check(handler.createSession(params).has_value(), "Create buffer session");

    auto [drop, dropped] = handler.handleUlPacket(ul);
    check(drop == Destination::Drop && dropped.empty(), "FAR DROP");
    auto [result, output] = handler.handleDlPacket(dl);
    check(result == Destination::Buffer && output.empty(), "Buffer packet");
    check(smf.notifications == 1, "NOCP");
    check(handler.handleDlPacket(dl).first == Destination::Drop, "Buffer full");
    check(smf.reports == 0, "No usage for dropped or buffered traffic");
}

void testQuota(const Packet& ul, const Packet& dl, uint32_t quotaFarId) {
    TestSmf smf;
    PacketHandler handler(smf);
    auto params = session();
    params.pdrs[0].urrId = 7;
    params.pdrs[1].urrId = 7;
    params.urrs = {{7, 33, 60, quotaFarId, true, true}};
    params.fars.push_back({3, Action::Forward, Interface::Core, 0x40});
    check(handler.createSession(params).has_value(), "Create quota session");

    check(handler.handleUlPacket(ul).first == Destination::Core, "First packet");
    check(smf.reports == 1, "Threshold reached");
    check(handler.handleDlPacket(dl).first == Destination::Access, "Packet crossing quota");
    check(smf.reports == 2, "Quota reached");
    auto [dst, packet] = handler.handleUlPacket(ul);
    if (quotaFarId == 0) {
        check(dst == Destination::Drop && packet.empty(), "Drop after quota");
    } else {
        check(dst == Destination::Core && packet.at(1) == 0x40, "Switch FAR");
    }
    check(smf.reports == 2, "Usage reports");
}

int main() {
    auto ul = readPacket("examples/ul.bin");
    auto dl = readPacket("examples/dl.bin");
    testForwarding(ul, dl);
    testDropAndBuffer(ul, dl);
    testQuota(ul, dl, 0);
    testQuota(ul, dl, 3);
}
