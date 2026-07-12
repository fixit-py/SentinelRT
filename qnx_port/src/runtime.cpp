#include "sentinelrt/runtime.hpp"

#include <filesystem>
#include <iostream>

namespace sentinelrt {

namespace {
std::mutex console_mutex;

void console_log(const std::string& message) {
    std::lock_guard<std::mutex> guard(console_mutex);
    std::cout << now_iso8601() << " [sentinelrt] " << message << std::endl;
}

std::string json_feature_map(const std::unordered_map<std::string, double>& values) {
    std::ostringstream out;
    out << "{";
    bool first = true;
    for (const auto& [key, value] : values) {
        if (!first) {
            out << ",";
        }
        first = false;
        out << "\"" << escape_json(key) << "\":" << value;
    }
    out << "}";
    return out.str();
}
} // namespace

Runtime::Runtime(std::string dataset_path, std::string model_path, std::string log_path, int replay_delay_ms)
    : dataset_path_(std::move(dataset_path)),
      model_path_(std::move(model_path)),
      log_path_(std::move(log_path)),
      replay_delay_ms_(replay_delay_ms) {
    snapshot_.status = "loading";
    refresh_service_status_locked();
    console_log("runtime created");
}

Runtime::~Runtime() {
    stop();
}

void Runtime::start() {
    std::lock_guard<std::mutex> guard(mutex_);
    if (worker_.joinable()) {
        return;
    }
    stop_requested_ = false;
    console_log("runtime start requested");
    worker_ = std::thread(&Runtime::run, this);
}

void Runtime::stop() {
    {
        std::lock_guard<std::mutex> guard(mutex_);
        stop_requested_ = true;
    }
    console_log("runtime stop requested");
    queue_cv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
    if (capture_worker_.joinable()) {
        capture_worker_.join();
    }
    if (inference_worker_.joinable()) {
        inference_worker_.join();
    }
}

RuntimeSnapshot Runtime::snapshot() const {
    std::lock_guard<std::mutex> guard(mutex_);
    if (!dashboard_enabled_) {
        RuntimeSnapshot frozen = frozen_snapshot_;
        frozen.capture_status = snapshot_.capture_status;
        frozen.inference_status = snapshot_.inference_status;
        frozen.logger_status = snapshot_.logger_status;
        frozen.dashboard_status = snapshot_.dashboard_status;
        frozen.queued_records = snapshot_.queued_records;
        return frozen;
    }
    return snapshot_;
}

bool Runtime::service_enabled(const std::string& service) const {
    std::lock_guard<std::mutex> guard(mutex_);
    if (service == "capture") {
        return capture_enabled_;
    }
    if (service == "inference") {
        return inference_enabled_;
    }
    if (service == "logger") {
        return logger_enabled_;
    }
    if (service == "dashboard") {
        return dashboard_enabled_;
    }
    return false;
}

bool Runtime::set_service_enabled(const std::string& service, bool enabled) {
    std::lock_guard<std::mutex> guard(mutex_);
    bool changed = false;
    if (service == "capture") {
        changed = capture_enabled_ != enabled;
        capture_enabled_ = enabled;
    } else if (service == "inference") {
        changed = inference_enabled_ != enabled;
        inference_enabled_ = enabled;
    } else if (service == "logger") {
        changed = logger_enabled_ != enabled;
        logger_enabled_ = enabled;
    } else if (service == "dashboard") {
        changed = dashboard_enabled_ != enabled;
        if (!enabled) {
            frozen_snapshot_ = snapshot_;
        }
        dashboard_enabled_ = enabled;
    }
    refresh_service_status_locked();
    queue_cv_.notify_all();
    if (changed) {
        console_log(service + std::string(enabled ? " enabled" : " disabled"));
    }
    return changed;
}

void Runtime::log_event(const FeatureRecord& record, const Prediction& prediction) {
    std::filesystem::path log_file(log_path_);
    if (log_file.has_parent_path()) {
        std::filesystem::create_directories(log_file.parent_path());
    }
    std::ofstream out(log_path_, std::ios::app);
    out << "{"
        << "\"timestamp\":\"" << escape_json(now_iso8601()) << "\","
        << "\"sequence\":" << snapshot_.current_sequence << ","
        << "\"sim_time\":\"" << escape_json(record.timestamp) << "\","
        << "\"source_timestamp\":\"" << escape_json(record.source_timestamp) << "\","
        << "\"prediction\":\"" << escape_json(prediction.label) << "\","
        << "\"confidence\":" << prediction.confidence << ","
        << "\"latency_ms\":" << prediction.latency_ms << ","
        << "\"raw_label\":\"" << escape_json(record.label) << "\","
        << "\"severity\":\"" << escape_json(snapshot_.current_severity) << "\","
        << "\"threat_score\":" << snapshot_.current_threat_score
        << "}\n";
}

std::string Runtime::severity_for_label(const std::string& label) {
    std::string lower;
    lower.reserve(label.size());
    for (char ch : label) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    if (lower == "normal") {
        return "Low";
    }
    if (lower == "scanning" || lower == "probe" || lower == "discovering_resources") {
        return "Medium";
    }
    if (lower == "dos" || lower == "backdoor" || lower == "mitm" || lower == "c&c") {
        return "High";
    }
    return "Critical";
}

int Runtime::threat_score_for_label(const std::string& label, double confidence) {
    std::string severity = severity_for_label(label);
    int base = 20;
    if (severity == "Low") {
        base = 10;
    } else if (severity == "Medium") {
        base = 35;
    } else if (severity == "High") {
        base = 65;
    } else {
        base = 90;
    }
    int score = static_cast<int>(base * std::max(0.25, std::min(confidence, 1.0)));
    return std::max(1, std::min(score, 100));
}

std::string Runtime::overall_status_locked() const {
    if (stop_requested_) {
        return "stopped";
    }
    if (!capture_enabled_ || !inference_enabled_ || !logger_enabled_ || !dashboard_enabled_) {
        return "degraded";
    }
    return "running";
}

void Runtime::refresh_service_status_locked() {
    snapshot_.capture_status = capture_enabled_ ? "running" : "stopped";
    snapshot_.inference_status = inference_enabled_ ? "running" : "stopped";
    snapshot_.logger_status = logger_enabled_ ? "running" : "stopped";
    snapshot_.dashboard_status = dashboard_enabled_ ? "running" : "stopped";
    snapshot_.status = overall_status_locked();
}

void Runtime::capture_loop() {
    try {
        console_log("capture service started");
        CsvDataset dataset(prepared_dataset_path_);
        FeatureRecord record;
        while (true) {
            {
                std::lock_guard<std::mutex> guard(mutex_);
                if (stop_requested_) {
                    break;
                }
            }
            if (!service_enabled("capture")) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }
            {
                std::unique_lock<std::mutex> lock(mutex_);
                if (queue_.size() > 512) {
                    refresh_service_status_locked();
                    queue_cv_.wait_for(lock, std::chrono::milliseconds(50));
                    continue;
                }
            }
            if (!dataset.next(record)) {
                dataset.rewind();
                continue;
            }
            {
                std::lock_guard<std::mutex> guard(mutex_);
                queue_.push_back(record);
                snapshot_.queued_records = queue_.size();
                refresh_service_status_locked();
            }
            queue_cv_.notify_one();
            std::this_thread::sleep_for(std::chrono::milliseconds(replay_delay_ms_));
        }
    } catch (const std::exception& ex) {
        std::lock_guard<std::mutex> guard(mutex_);
        snapshot_.status = std::string("capture error: ") + ex.what();
        snapshot_.capture_status = "error";
        console_log(std::string("capture service error: ") + ex.what());
    }
}

void Runtime::inference_loop() {
    try {
        console_log("inference service started");
        while (true) {
            FeatureRecord record;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                queue_cv_.wait(lock, [&]() {
                    return stop_requested_ || (!queue_.empty() && inference_enabled_);
                });
                if (stop_requested_) {
                    break;
                }
                if (!inference_enabled_ || queue_.empty()) {
                    refresh_service_status_locked();
                    continue;
                }
                record = std::move(queue_.front());
                queue_.pop_front();
                snapshot_.queued_records = queue_.size();
                refresh_service_status_locked();
            }
            auto prediction = model_.predict(record);
            if (service_enabled("logger")) {
                log_event(record, prediction);
            }
            update_state(record, prediction);
        }
    } catch (const std::exception& ex) {
        std::lock_guard<std::mutex> guard(mutex_);
        snapshot_.status = std::string("inference error: ") + ex.what();
        snapshot_.inference_status = "error";
        console_log(std::string("inference service error: ") + ex.what());
    }
}

void Runtime::update_state(const FeatureRecord& record, const Prediction& prediction) {
    std::lock_guard<std::mutex> guard(mutex_);
    std::size_t sequence = ++next_sequence_;
    snapshot_.status = "running";
    snapshot_.current_sequence = sequence;
    snapshot_.current_prediction = prediction.label;
    snapshot_.current_confidence = prediction.confidence;
    snapshot_.current_latency_ms = prediction.latency_ms;
    snapshot_.processed_records += 1;
    if (prediction.label != "Normal" && prediction.label != "normal") {
        snapshot_.total_attacks += 1;
    }
    snapshot_.attack_rate = snapshot_.processed_records == 0
        ? 0.0
        : static_cast<double>(snapshot_.total_attacks) / static_cast<double>(snapshot_.processed_records);
    snapshot_.current_time = record.timestamp;
    snapshot_.current_severity = severity_for_label(prediction.label);
    snapshot_.current_threat_score = threat_score_for_label(prediction.label, prediction.confidence);
    if (!record.label.empty()) {
        snapshot_.actual_distribution[record.label] += 1;
    }
    snapshot_.predicted_distribution[prediction.label] += 1;
    snapshot_.predicted_latency_sum[prediction.label] += prediction.latency_ms;
    snapshot_.predicted_latency_count[prediction.label] += 1;
    snapshot_.throughput_rps = 0.0;
    auto elapsed = std::chrono::steady_clock::now() - start_time_;
    double seconds = std::chrono::duration<double>(elapsed).count();
    if (seconds > 0.0) {
        snapshot_.throughput_rps = static_cast<double>(snapshot_.processed_records) / seconds;
    }
    snapshot_.most_common_attack = "-";
    std::size_t most_common = 0;
    for (const auto& [label, count] : snapshot_.predicted_distribution) {
        if (count > most_common) {
            most_common = count;
            snapshot_.most_common_attack = label;
        }
    }
    snapshot_.last_update = record.timestamp;

    std::map<std::string, std::string> event{
        {"sequence", std::to_string(sequence)},
        {"timestamp", record.timestamp},
        {"source_timestamp", record.source_timestamp},
        {"prediction", prediction.label},
        {"confidence", std::to_string(prediction.confidence)},
        {"latency_ms", std::to_string(prediction.latency_ms)},
        {"source", record.source},
        {"raw_label", record.label},
        {"severity", snapshot_.current_severity},
        {"threat_score", std::to_string(snapshot_.current_threat_score)},
        {"features", json_feature_map(record.features)},
    };
    snapshot_.recent_events.insert(snapshot_.recent_events.begin(), std::move(event));
    if (snapshot_.recent_events.size() > 200) {
        snapshot_.recent_events.pop_back();
    }
}

void Runtime::run() {
    try {
        {
            std::lock_guard<std::mutex> guard(mutex_);
            snapshot_.status = "loading";
        }
        console_log("loading dataset and model");

        prepared_dataset_path_ = prepare_timeline_dataset(dataset_path_, std::filesystem::path(model_path_).parent_path().string());
        CsvDataset prepared_dataset(prepared_dataset_path_);
        std::filesystem::path model_file(model_path_);
        if (std::filesystem::exists(model_file)) {
            console_log("loading cached model");
            model_ = GaussianModel::load(model_path_);
            if (!GaussianModel::is_compatible(model_, prepared_dataset)) {
                console_log("cached model incompatible, retraining");
                model_ = GaussianModel::train(dataset_path_, model_path_);
            }
        } else {
            console_log("training model from dataset");
            model_ = GaussianModel::train(dataset_path_, model_path_);
        }

        start_time_ = std::chrono::steady_clock::now();
        {
            std::lock_guard<std::mutex> guard(mutex_);
            refresh_service_status_locked();
        }
        console_log("runtime ready");

        capture_worker_ = std::thread(&Runtime::capture_loop, this);
        inference_worker_ = std::thread(&Runtime::inference_loop, this);
        if (capture_worker_.joinable()) {
            capture_worker_.join();
        }
        if (inference_worker_.joinable()) {
            inference_worker_.join();
        }
        {
            std::lock_guard<std::mutex> guard(mutex_);
            refresh_service_status_locked();
            snapshot_.status = "stopped";
        }
        console_log("runtime stopped");
    } catch (const std::exception& ex) {
        std::lock_guard<std::mutex> guard(mutex_);
        snapshot_.status = std::string("runtime error: ") + ex.what();
        console_log(std::string("runtime error: ") + ex.what());
    }
}

} // namespace sentinelrt
