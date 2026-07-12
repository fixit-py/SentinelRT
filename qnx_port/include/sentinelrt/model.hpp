#pragma once

#include "data.hpp"

namespace sentinelrt {

struct Prediction {
    std::string label;
    double confidence;
    double latency_ms;
};

struct ClassStats {
    std::size_t count = 0;
    std::vector<double> mean;
    std::vector<double> variance;
};

class GaussianModel {
  public:
    GaussianModel() = default;

    static GaussianModel train(const std::string& dataset_path, const std::string& model_path);
    static GaussianModel load(const std::string& model_path);
    static bool is_compatible(const GaussianModel& model, const CsvDataset& dataset);
    void save(const std::string& model_path) const;

    Prediction predict(const FeatureRecord& record) const;
    const std::vector<std::string>& labels() const { return labels_; }
    const std::vector<std::string>& feature_names() const { return feature_names_; }

  private:
    std::vector<std::string> feature_names_;
    std::vector<std::string> labels_;
    std::unordered_map<std::string, ClassStats> stats_;
    std::unordered_map<std::string, double> priors_;
};

} // namespace sentinelrt
