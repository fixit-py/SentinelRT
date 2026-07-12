#include "sentinelrt/runtime.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <thread>

using namespace sentinelrt;

int main() {
    const char* dataset_env = std::getenv("SENTINELRT_DATA_PATH");
    const char* model_env = std::getenv("SENTINELRT_MODEL_PATH");
    const char* log_env = std::getenv("SENTINELRT_LOG_PATH");
    const char* replay_env = std::getenv("SENTINELRT_REPLAY_DELAY_MS");

    std::string dataset_path = dataset_env ? dataset_env : "/home/fixit/.cache/sentinelrt/X-IIoTID dataset.csv";
    std::string model_path = model_env ? model_env : "/home/fixit/.cache/sentinelrt/sentinelrtd.model";
    std::string log_path = log_env ? log_env : "logs/inference.jsonl";
    int replay_delay_ms = replay_env ? std::atoi(replay_env) : 200;

    try {
        std::cout << "SentinelRT daemon starting" << '\n';
        std::cout << "  dataset: " << dataset_path << '\n';
        std::cout << "  model:   " << model_path << '\n';
        std::cout << "  log:     " << log_path << '\n';
        Runtime runtime(dataset_path, model_path, log_path, replay_delay_ms);
        runtime.start();
        std::cout << "SentinelRT daemon ready" << '\n';
        while (true) {
            std::this_thread::sleep_for(std::chrono::seconds(60));
        }
    } catch (const std::exception& ex) {
        std::cerr << "SentinelRT daemon error: " << ex.what() << '\n';
        return 1;
    }
    return 0;
}
