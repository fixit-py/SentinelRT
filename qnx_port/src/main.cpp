#include "sentinelrt/log_viewer.hpp"

#include <cstdlib>
#include <iostream>

using namespace sentinelrt;

int main() {
    const char* log_env = std::getenv("SENTINELRT_LOG_PATH");

    std::string log_path = log_env ? log_env : "logs/inference.jsonl";

    try {
        std::cout << "SentinelRT log viewer starting" << '\n';
        std::cout << "  log:   " << log_path << '\n';
        std::cout << "  port:  10000" << '\n';
        LogViewerServer server(log_path, "0.0.0.0", 10000);
        server.serve();
    } catch (const std::exception& ex) {
        std::cerr << "SentinelRT viewer error: " << ex.what() << '\n';
        return 1;
    }
    return 0;
}
