#pragma once
#include <string>
int serve(const std::string &socket);
int rpc_call(const std::string &socket, const std::string &request);
