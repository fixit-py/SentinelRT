#pragma once

#include "common.hpp"

namespace sentinelrt {

struct FeatureRecord {
    std::string timestamp;
    std::string source_timestamp;
    std::unordered_map<std::string, double> features;
    std::string label;
    std::string source;
};

class CsvDataset {
  public:
    explicit CsvDataset(std::string path);

    bool next(FeatureRecord& record);
    void rewind();
    const std::vector<std::string>& feature_names() const { return feature_names_; }
    const std::vector<std::string>& labels() const { return labels_; }

  private:
    void load_header();
    void reset_stream();
    bool parse_row(const std::vector<std::string>& row, FeatureRecord& record);

    std::string path_;
    std::ifstream stream_;
    std::vector<std::string> header_;
    std::vector<std::string> feature_names_;
    std::vector<std::string> labels_;
};

std::string prepare_timeline_dataset(const std::string& source_path, const std::string& cache_dir);

} // namespace sentinelrt
