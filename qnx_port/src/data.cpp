#include "sentinelrt/data.hpp"

#include <filesystem>

namespace sentinelrt {

namespace {
bool is_label_column(const std::string& name) {
    return name == "class1" || name == "class2" || name == "class3";
}

bool is_non_numeric_metadata(const std::string& name) {
    return name == "Date" || name == "Timestamp" || name == "timestamp" || name == "sim_time" || name == "source_timestamp" ||
           name == "Scr_IP" || name == "Des_IP" ||
           name == "Protocol" || name == "Service" || name == "Conn_state" || name == "label" || is_label_column(name);
}
} // namespace

CsvDataset::CsvDataset(std::string path) : path_(std::move(path)) {
    reset_stream();
    load_header();
}

void CsvDataset::reset_stream() {
    if (stream_.is_open()) {
        stream_.close();
    }
    stream_.open(path_);
}

void CsvDataset::rewind() {
    reset_stream();
    std::string line;
    std::getline(stream_, line);
}

void CsvDataset::load_header() {
    reset_stream();
    std::string line;
    if (!std::getline(stream_, line)) {
        throw std::runtime_error("dataset file is empty: " + path_);
    }
    header_ = split_csv_line(line);
    feature_names_.clear();
    for (const auto& name : header_) {
        if (!is_non_numeric_metadata(name)) {
            feature_names_.push_back(name);
        }
    }
    labels_.clear();
    labels_.push_back("class1");
    labels_.push_back("class2");
    labels_.push_back("class3");
}

bool CsvDataset::parse_row(const std::vector<std::string>& row, FeatureRecord& record) {
    if (row.size() != header_.size()) {
        return false;
    }
    record.features.clear();
    record.label.clear();
    record.timestamp.clear();
    record.source = path_;

    for (std::size_t index = 0; index < header_.size(); ++index) {
        const std::string& name = header_[index];
        const std::string& value = row[index];
        if (name == "sim_time") {
            record.timestamp = value;
            continue;
        }
        if (name == "source_timestamp" || name == "Timestamp" || name == "timestamp") {
            record.source_timestamp = value;
            if (record.timestamp.empty()) {
                record.timestamp = value;
            }
            continue;
        }
        if (name == "label" || name == "class1") {
            record.label = value;
            continue;
        }
        if (is_non_numeric_metadata(name)) {
            continue;
        }
        auto numeric = to_number(value);
        if (numeric.has_value()) {
            record.features[name] = numeric.value();
        }
    }
    if (record.timestamp.empty()) {
        record.timestamp = now_iso8601();
    }
    if (record.source_timestamp.empty()) {
        record.source_timestamp = record.timestamp;
    }
    return true;
}

bool CsvDataset::next(FeatureRecord& record) {
    std::string line;
    if (!stream_.is_open()) {
        return false;
    }
    while (std::getline(stream_, line)) {
        if (line.empty()) {
            continue;
        }
        auto row = split_csv_line(line);
        if (parse_row(row, record)) {
            return true;
        }
    }
    return false;
}

std::string prepare_timeline_dataset(const std::string& source_path, const std::string& cache_dir) {
    std::filesystem::path source(source_path);
    if (!std::filesystem::exists(source)) {
        throw std::runtime_error("dataset file not found: " + source_path);
    }

    std::filesystem::path output_dir(cache_dir);
    output_dir /= "timeline";
    std::filesystem::create_directories(output_dir);
    std::filesystem::path output = output_dir / (source.stem().string() + ".timeline.csv");

    bool regenerate = true;
    if (std::filesystem::exists(output)) {
        auto source_time = std::filesystem::last_write_time(source);
        auto output_time = std::filesystem::last_write_time(output);
        regenerate = source_time > output_time;
    }

    if (!regenerate) {
        return output.string();
    }

    std::ifstream input(source);
    if (!input.is_open()) {
        throw std::runtime_error("could not open dataset: " + source_path);
    }

    std::vector<std::vector<std::string>> rows;
    std::string line;
    if (!std::getline(input, line)) {
        throw std::runtime_error("dataset file is empty: " + source_path);
    }
    auto header = split_csv_line(line);
    std::size_t timestamp_index = header.size();
    for (std::size_t i = 0; i < header.size(); ++i) {
        if (header[i] == "Timestamp" || header[i] == "timestamp") {
            timestamp_index = i;
            break;
        }
    }

    while (std::getline(input, line)) {
        if (line.empty()) {
            continue;
        }
        rows.push_back(split_csv_line(line));
    }

    std::ofstream out(output, std::ios::trunc);
    if (!out.is_open()) {
        throw std::runtime_error("could not write timeline dataset: " + output.string());
    }

    out << "sim_time,source_timestamp";
    for (const auto& column : header) {
        if (column != "Timestamp" && column != "timestamp") {
            out << "," << column;
        }
    }
    out << "\n";

    const std::size_t total = rows.empty() ? 1 : rows.size();
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& row = rows[i];
        std::string source_timestamp = timestamp_index < row.size() ? row[timestamp_index] : now_iso8601();
        std::size_t seconds = (86400ULL * i) / total;
        std::size_t hour = seconds / 3600;
        std::size_t minute = (seconds % 3600) / 60;
        std::size_t second = seconds % 60;

        out << std::setfill('0') << std::setw(2) << hour << ":"
            << std::setfill('0') << std::setw(2) << minute << ":"
            << std::setfill('0') << std::setw(2) << second << ","
            << source_timestamp;

        for (std::size_t j = 0; j < header.size(); ++j) {
            if (header[j] == "Timestamp" || header[j] == "timestamp") {
                continue;
            }
            out << "," << (j < row.size() ? row[j] : "");
        }
        out << "\n";
    }

    return output.string();
}

} // namespace sentinelrt
