#include "packet_handler.h"

#include <fstream>
#include <iostream>
#include <iterator>
#include <string>

class ConsoleSmf : public ISmf {
public:
    void onDlDataReport(Seid seid, uint32_t pdrId) override {
        std::cout << "  onDlDataReport seid=" << seid << " pdr=" << pdrId << '\n';
    }

    void onUsageReport(Seid seid, uint32_t urrId, Trigger trigger, uint64_t count) override {
        const char* name = trigger == Trigger::Volth ? "VOLTH" : "VOLQU";
        std::cout << "  onUsageReport seid=" << seid << " urr=" << urrId
                  << " " << name << " packets=" << count << '\n';
    }
};

SessionParams exampleSession() {
    SessionParams params{};
    params.localTeid = 100;
    params.pdrs = {
        {1, Interface::Access, 0, 9, 1, 0, 1},
        {2, Interface::Core, ip(10, 0, 0, 2), 0, 2, 1, 1}
    };

    Far uplink{1, Action::Forward, Interface::Core, 0x20};
    Far downlink{2, Action::Forward, Interface::Access, 0x28};
    downlink.tunnel = Tunnel{ip(192, 0, 2, 1), ip(192, 0, 2, 2), 200};

    Far afterQuota{3, Action::Buffer};
    afterQuota.barId = 1;
    afterQuota.notify = true;

    params.fars = {uplink, downlink, afterQuota};
    params.bars = {{1, 2}};
    params.qers = {{1, 9}};
    params.urrs = {{1, 2, 3, 3, true, true}};
    return params;
}

const char* name(Destination dst) {
    switch (dst) {
        case Destination::Core: return "CORE";
        case Destination::Access: return "ACCESS";
        case Destination::Buffer: return "BUFFER";
        case Destination::Drop: return "DROP";
    }
    return "UNKNOWN";
}

int main(int argc, char** argv) {
    if (argc < 3 || argc % 2 == 0) {
        std::cerr << "Usage: small_upf <ul|dl> <file> [<ul|dl> <file> ...]\n";
        return 1;
    }
    ConsoleSmf smf;
    PacketHandler handler(smf);
    if (!handler.createSession(exampleSession())) {
        std::cerr << "Invalid session parameters\n";
        return 1;
    }

    for (int i = 1; i < argc; i += 2) {
        std::string direction = argv[i];
        if (direction != "ul" && direction != "dl") {
            std::cerr << "Expected ul or dl, got " << direction << '\n';
            return 1;
        }
        std::ifstream file(argv[i + 1], std::ios::binary);
        if (!file) {
            std::cerr << "Cannot open " << argv[i + 1] << '\n';
            return 1;
        }
        Packet packet(std::istreambuf_iterator<char>(file), {});
        std::cout << direction << " " << argv[i + 1] << '\n';
        Result result = direction == "ul" ? handler.handleUlPacket(std::move(packet))
                                          : handler.handleDlPacket(std::move(packet));
        std::cout << "  " << name(result.first) << " bytes=" << result.second.size() << '\n';
    }
}
