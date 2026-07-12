#pragma once

#include "model.hpp"

namespace sentinelrt {

struct RuntimeSnapshot {
    std::string status = "idle";
    std::string capture_status = "running";
    std::string inference_status = "running";
    std::string logger_status = "running";
    std::string dashboard_status = "running";
    std::size_t current_sequence = 0;
    std::string current_prediction = "-";
    double current_confidence = 0.0;
    double current_latency_ms = 0.0;
    std::size_t processed_records = 0;
    std::size_t total_attacks = 0;
    double attack_rate = 0.0;
    double throughput_rps = 0.0;
    std::string current_time;
    std::string current_severity = "Low";
    int current_threat_score = 0;
    std::string most_common_attack = "-";
    std::unordered_map<std::string, std::size_t> actual_distribution;
    std::unordered_map<std::string, std::size_t> predicted_distribution;
    std::unordered_map<std::string, double> predicted_latency_sum;
    std::unordered_map<std::string, std::size_t> predicted_latency_count;
    std::size_t queued_records = 0;
    std::vector<std::map<std::string, std::string>> recent_events;
    std::string last_update;
};

class Runtime {
  public:
    Runtime(std::string dataset_path, std::string model_path, std::string log_path, int replay_delay_ms);
    ~Runtime();

    void start();
    void stop();
    RuntimeSnapshot snapshot() const;
    bool set_service_enabled(const std::string& service, bool enabled);
    bool service_enabled(const std::string& service) const;
    std::string dataset_path() const { return dataset_path_; }
    std::string prepared_dataset_path() const { return prepared_dataset_path_; }
    Prediction predict(const FeatureRecord& record) const { return model_.predict(record); }

  private:
    void run();
    void capture_loop();
    void inference_loop();
    void update_state(const FeatureRecord& record, const Prediction& prediction);
    void log_event(const FeatureRecord& record, const Prediction& prediction);
    void refresh_service_status_locked();
    static std::string severity_for_label(const std::string& label);
    static int threat_score_for_label(const std::string& label, double confidence);
    std::string overall_status_locked() const;

    std::string dataset_path_;
    std::string prepared_dataset_path_;
    std::string model_path_;
    std::string log_path_;
    int replay_delay_ms_;
    std::chrono::steady_clock::time_point start_time_;
    mutable std::mutex mutex_;
    std::condition_variable queue_cv_;
    std::deque<FeatureRecord> queue_;
    RuntimeSnapshot snapshot_;
    RuntimeSnapshot frozen_snapshot_;
    GaussianModel model_;
    std::thread worker_;
    std::thread capture_worker_;
    std::thread inference_worker_;
    bool stop_requested_ = false;
    bool capture_enabled_ = true;
    bool inference_enabled_ = true;
    bool logger_enabled_ = true;
    bool dashboard_enabled_ = true;
    std::size_t next_sequence_ = 0;
};

} // namespace sentinelrt
