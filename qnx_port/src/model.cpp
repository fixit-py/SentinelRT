#include "sentinelrt/model.hpp"

#include <algorithm>
#include <filesystem>
#include <limits>
#include <numeric>

namespace sentinelrt {

namespace {
std::vector<std::string> default_attack_labels() {
    return {
        "BruteForce",
        "C&C",
        "Dictionary",
        "Discovering_resources",
        "Exfiltration",
        "Fake_notification",
        "False_data_injection",
        "Generic_scanning",
        "MQTT_cloud_broker_subscription",
        "MitM",
        "Modbus_register_reading",
        "Normal",
        "RDOS",
        "Reverse_shell",
        "Scanning_vulnerability",
        "TCP Relay",
        "crypto-ransomware",
        "fuzzing",
        "insider_malcious",
    };
}

std::string feature_csv(const std::vector<double>& values) {
    std::ostringstream out;
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index != 0) {
            out << ',';
        }
        out << std::setprecision(12) << values[index];
    }
    return out.str();
}

std::vector<double> parse_feature_csv(const std::string& line) {
    auto cells = split_csv_line(line);
    std::vector<double> values;
    values.reserve(cells.size());
    for (const auto& cell : cells) {
        values.push_back(std::stod(cell));
    }
    return values;
}

bool contains_label(const std::vector<std::string>& labels, const std::string& label) {
    return std::find(labels.begin(), labels.end(), label) != labels.end();
}

std::vector<std::string> build_training_labels(CsvDataset& dataset) {
    std::vector<std::string> labels = default_attack_labels();
    std::unordered_map<std::string, bool> seen;
    for (const auto& label : labels) {
        seen[label] = true;
    }

    FeatureRecord record;
    while (dataset.next(record)) {
        if (record.label.empty() || seen[record.label]) {
            continue;
        }
        seen[record.label] = true;
        labels.push_back(record.label);
    }

    dataset.rewind();
    return labels;
}

} // namespace

GaussianModel GaussianModel::train(const std::string& dataset_path, const std::string& model_path) {
    auto prepared_path = prepare_timeline_dataset(dataset_path, std::filesystem::path(model_path).parent_path().string());
    CsvDataset dataset(prepared_path);
    GaussianModel model;
    model.feature_names_ = dataset.feature_names();
    model.labels_ = build_training_labels(dataset);

    std::unordered_map<std::string, std::vector<double>> sum;
    std::unordered_map<std::string, std::vector<double>> sumsq;
    std::unordered_map<std::string, std::size_t> counts;
    for (const auto& label : model.labels_) {
        sum[label] = std::vector<double>(model.feature_names_.size(), 0.0);
        sumsq[label] = std::vector<double>(model.feature_names_.size(), 0.0);
        counts[label] = 0;
    }

    FeatureRecord record;
    while (dataset.next(record)) {
        if (counts.find(record.label) == counts.end()) {
            continue;
        }
        counts[record.label] += 1;
        for (std::size_t index = 0; index < model.feature_names_.size(); ++index) {
            const auto& name = model.feature_names_[index];
            auto it = record.features.find(name);
            double value = (it == record.features.end()) ? 0.0 : it->second;
            sum[record.label][index] += value;
            sumsq[record.label][index] += value * value;
        }
    }

    std::size_t total = 0;
    for (const auto& [label, count] : counts) {
        total += count;
    }
    total = std::max<std::size_t>(total, 1);

    for (const auto& label : model.labels_) {
        std::size_t count = counts[label];
        if (count == 0) {
            continue;
        }
        ClassStats stats;
        stats.count = count;
        stats.mean.resize(model.feature_names_.size(), 0.0);
        stats.variance.resize(model.feature_names_.size(), 1e-6);
        for (std::size_t index = 0; index < model.feature_names_.size(); ++index) {
            stats.mean[index] = sum[label][index] / static_cast<double>(count);
            double variance = (sumsq[label][index] / static_cast<double>(count)) - (stats.mean[index] * stats.mean[index]);
            stats.variance[index] = std::max(variance, 1e-6);
        }
        model.stats_[label] = std::move(stats);
        model.priors_[label] = static_cast<double>(count) / static_cast<double>(total);
    }

    model.save(model_path);
    return model;
}

bool GaussianModel::is_compatible(const GaussianModel& model, const CsvDataset& dataset) {
    if (model.feature_names_.empty() || model.labels_.empty()) {
        return false;
    }
    if (model.stats_.size() < 2) {
        return false;
    }
    if (model.feature_names_ != dataset.feature_names()) {
        return false;
    }
    return true;
}

GaussianModel GaussianModel::load(const std::string& model_path) {
    std::ifstream in(model_path);
    if (!in.is_open()) {
        throw std::runtime_error("could not open model file: " + model_path);
    }

    GaussianModel model;
    std::string line;
    while (std::getline(in, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#') {
            continue;
        }
        if (line.rfind("feature_names:", 0) == 0) {
            auto values = split_csv_line(line.substr(std::string("feature_names:").size()));
            model.feature_names_ = std::move(values);
            continue;
        }
        if (line.rfind("labels:", 0) == 0) {
            auto values = split_csv_line(line.substr(std::string("labels:").size()));
            model.labels_ = std::move(values);
            continue;
        }
        if (line.rfind("label=", 0) == 0) {
            std::string label = line.substr(std::string("label=").size());
            ClassStats stats;
            std::getline(in, line);
            stats.count = static_cast<std::size_t>(std::stoull(line.substr(std::string("count=").size())));
            std::getline(in, line);
            model.priors_[label] = std::stod(line.substr(std::string("prior=").size()));
            std::getline(in, line);
            stats.mean = parse_feature_csv(line.substr(std::string("mean=").size()));
            std::getline(in, line);
            stats.variance = parse_feature_csv(line.substr(std::string("variance=").size()));
            model.stats_[label] = std::move(stats);
        }
    }
    if (model.labels_.empty()) {
        model.labels_ = default_attack_labels();
    }
    return model;
}

void GaussianModel::save(const std::string& model_path) const {
    std::filesystem::path target(model_path);
    if (target.has_parent_path()) {
        std::filesystem::create_directories(target.parent_path());
    }
    std::ofstream out(model_path, std::ios::trunc);
    if (!out.is_open()) {
        throw std::runtime_error("could not write model file: " + model_path);
    }

    out << "feature_names:";
    for (std::size_t index = 0; index < feature_names_.size(); ++index) {
        if (index != 0) {
            out << ',';
        }
        out << feature_names_[index];
    }
    out << '\n';

    out << "labels:";
    for (std::size_t index = 0; index < labels_.size(); ++index) {
        if (index != 0) {
            out << ',';
        }
        out << labels_[index];
    }
    out << '\n';

    for (const auto& label : labels_) {
        auto stats_it = stats_.find(label);
        if (stats_it == stats_.end()) {
            continue;
        }
        const auto& stats = stats_it->second;
        out << "label=" << label << '\n';
        out << "count=" << stats.count << '\n';
        out << "prior=" << priors_.at(label) << '\n';
        out << "mean=" << feature_csv(stats.mean) << '\n';
        out << "variance=" << feature_csv(stats.variance) << '\n';
    }
}

Prediction GaussianModel::predict(const FeatureRecord& record) const {
    auto start = std::chrono::steady_clock::now();
    std::vector<double> scores;
    scores.reserve(labels_.size());

    for (const auto& label : labels_) {
        auto stats_it = stats_.find(label);
        if (stats_it == stats_.end()) {
            scores.push_back(-1e9);
            continue;
        }
        const auto& stats = stats_it->second;
        double score = std::log(std::max(priors_.at(label), 1e-9));
        for (std::size_t index = 0; index < feature_names_.size(); ++index) {
            const auto& name = feature_names_[index];
            auto feature_it = record.features.find(name);
            double value = (feature_it == record.features.end()) ? 0.0 : feature_it->second;
            double mean = index < stats.mean.size() ? stats.mean[index] : 0.0;
            double variance = index < stats.variance.size() ? std::max(stats.variance[index], 1e-6) : 1e-6;
            score += -0.5 * std::log(variance) - ((value - mean) * (value - mean)) / (2.0 * variance);
        }
        scores.push_back(score);
    }

    double max_score = *std::max_element(scores.begin(), scores.end());
    std::vector<double> probabilities(scores.size(), 0.0);
    double sum = 0.0;
    for (std::size_t index = 0; index < scores.size(); ++index) {
        probabilities[index] = std::exp(scores[index] - max_score);
        sum += probabilities[index];
    }
    sum = std::max(sum, 1e-9);
    std::size_t best_index = 0;
    for (std::size_t index = 1; index < probabilities.size(); ++index) {
        if (probabilities[index] > probabilities[best_index]) {
            best_index = index;
        }
    }
    auto end = std::chrono::steady_clock::now();
    double latency_ms = std::chrono::duration<double, std::milli>(end - start).count();
    return Prediction{
        labels_[best_index],
        probabilities[best_index] / sum,
        latency_ms,
    };
}

} // namespace sentinelrt
