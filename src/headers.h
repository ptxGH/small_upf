#pragma once

#include "rules.h"

namespace headers {
bool validIpv4(const Packet& packet);
Ip destination(const Packet& packet);
void setTos(Packet& packet, uint8_t tos);
bool unpackUl(Packet& packet, Teid& teid, uint8_t& qfi);
bool wrapDl(Packet& packet, const Tunnel& tunnel, uint8_t qfi);
}
