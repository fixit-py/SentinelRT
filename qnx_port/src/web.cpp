#include "sentinelrt/web.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <netinet/in.h>
#include <optional>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

extern "C" int close(int);

namespace sentinelrt {

namespace {

std::string html_escape(const std::string& value) {
    std::string out;
    out.reserve(value.size());
    for (char ch : value) {
        switch (ch) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            default: out.push_back(ch); break;
        }
    }
    return out;
}

std::string shell_escape(const std::string& value) {
    std::string out = "'";
    for (char ch : value) {
        if (ch == '\'') {
            out += "'\\''";
        } else {
            out.push_back(ch);
        }
    }
    out.push_back('\'');
    return out;
}

std::string json_map(const std::unordered_map<std::string, std::size_t>& values) {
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

std::string json_double_map(const std::unordered_map<std::string, double>& values) {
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

std::string lower_copy(std::string value) {
    for (char& ch : value) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return value;
}

std::size_t parse_sequence_value(const std::map<std::string, std::string>& event);
std::string event_field(const std::map<std::string, std::string>& event, const std::string& key);

std::string strip_token(const std::string& token) {
    std::string out;
    for (char ch : token) {
        if (std::isalnum(static_cast<unsigned char>(ch)) || ch == ':' || ch == 'a' || ch == 'p' || ch == 'm') {
            out.push_back(ch);
        }
    }
    return out;
}

std::optional<std::string> parse_time_token(const std::string& token) {
    std::string t = lower_copy(strip_token(token));
    if (t.size() < 2) {
        return std::nullopt;
    }

    bool has_am = false;
    bool has_pm = false;
    if (t.size() >= 2 && t.substr(t.size() - 2) == "am") {
        has_am = true;
        t = t.substr(0, t.size() - 2);
    } else if (t.size() >= 2 && t.substr(t.size() - 2) == "pm") {
        has_pm = true;
        t = t.substr(0, t.size() - 2);
    } else {
        return std::nullopt;
    }

    int hour = 0;
    int minute = 0;
    std::size_t colon = t.find(':');
    try {
        if (colon == std::string::npos) {
            hour = std::stoi(t);
        } else {
            hour = std::stoi(t.substr(0, colon));
            minute = std::stoi(t.substr(colon + 1));
        }
    } catch (...) {
        return std::nullopt;
    }

    if (hour < 1 || hour > 12 || minute < 0 || minute > 59) {
        return std::nullopt;
    }
    if (has_pm && hour != 12) {
        hour += 12;
    }
    if (has_am && hour == 12) {
        hour = 0;
    }

    std::ostringstream out;
    out << std::setfill('0') << std::setw(2) << hour << ":"
        << std::setfill('0') << std::setw(2) << minute << ":00";
    return out.str();
}

bool question_mentions_future_time(const std::string& question, const std::string& current_time) {
    if (current_time.size() != 8) {
        return false;
    }
    std::istringstream input(question);
    std::string token;
    while (input >> token) {
        auto parsed = parse_time_token(token);
        if (parsed.has_value() && parsed.value() > current_time) {
            return true;
        }
    }
    return false;
}

std::optional<std::string> parse_clock_like_token(const std::string& token) {
    std::string cleaned;
    cleaned.reserve(token.size());
    for (char ch : token) {
        if (std::isdigit(static_cast<unsigned char>(ch)) || ch == ':' || ch == '.') {
            cleaned.push_back(ch);
        }
    }
    if (cleaned.empty()) {
        return std::nullopt;
    }
    for (char& ch : cleaned) {
        if (ch == '.') {
            ch = ':';
        }
    }

    int hour = 0;
    int minute = 0;
    int second = 0;
    char c1 = 0;
    char c2 = 0;
    std::istringstream input(cleaned);
    if (!(input >> hour >> c1 >> minute >> c2 >> second)) {
        return std::nullopt;
    }
    if (c1 != ':' || c2 != ':') {
        return std::nullopt;
    }
    if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
        return std::nullopt;
    }

    std::ostringstream out;
    out << std::setfill('0') << std::setw(2) << hour << ":"
        << std::setfill('0') << std::setw(2) << minute << ":"
        << std::setfill('0') << std::setw(2) << second;
    return out.str();
}

std::optional<std::string> extract_requested_time(const std::string& question) {
    std::istringstream input(question);
    std::string token;
    while (input >> token) {
        if (auto parsed = parse_clock_like_token(token); parsed.has_value()) {
            return parsed;
        }
        if (auto parsed = parse_time_token(token); parsed.has_value()) {
            return parsed;
        }
    }
    return std::nullopt;
}

std::vector<std::map<std::string, std::string>> sort_events_by_sequence(const std::vector<std::map<std::string, std::string>>& events) {
    std::vector<std::map<std::string, std::string>> ordered = events;
    std::sort(ordered.begin(), ordered.end(), [](const auto& left, const auto& right) {
        return parse_sequence_value(left) < parse_sequence_value(right);
    });
    return ordered;
}

std::optional<std::size_t> find_event_index_for_time(
    const std::vector<std::map<std::string, std::string>>& ordered,
    const std::string& target_time) {
    std::optional<std::size_t> exact;
    for (std::size_t i = 0; i < ordered.size(); ++i) {
        auto time = event_field(ordered[i], "timestamp");
        if (time == target_time) {
            exact = i;
            break;
        }
    }
    if (exact.has_value()) {
        return exact;
    }
    for (std::size_t i = 0; i < ordered.size(); ++i) {
        auto time = event_field(ordered[i], "timestamp");
        if (!time.empty() && time > target_time) {
            return i;
        }
    }
    if (ordered.empty()) {
        return std::nullopt;
    }
    return ordered.size() - 1;
}

struct ContextWindow {
    std::vector<std::map<std::string, std::string>> before;
    std::vector<std::map<std::string, std::string>> selected;
    std::vector<std::map<std::string, std::string>> after;
};

std::optional<ContextWindow> build_context_window(
    const std::vector<std::map<std::string, std::string>>& events,
    const std::string& target_time) {
    auto ordered = sort_events_by_sequence(events);
    auto index = find_event_index_for_time(ordered, target_time);
    if (!index.has_value()) {
        return std::nullopt;
    }

    std::size_t i = index.value();
    std::size_t before_start = i > 10 ? i - 10 : 0;
    std::size_t after_end = std::min(ordered.size(), i + 11);

    ContextWindow window;
    for (std::size_t j = before_start; j < i; ++j) {
        window.before.push_back(ordered[j]);
    }
    window.selected.push_back(ordered[i]);
    for (std::size_t j = i + 1; j < after_end; ++j) {
        window.after.push_back(ordered[j]);
    }
    return window;
}

std::string event_brief(const std::map<std::string, std::string>& event) {
    std::ostringstream out;
    out << "seq=" << event_field(event, "sequence")
        << " time=" << event_field(event, "timestamp")
        << " actual=" << event_field(event, "raw_label")
        << " predicted=" << event_field(event, "prediction")
        << " confidence=" << event_field(event, "confidence")
        << " severity=" << event_field(event, "severity")
        << " latency=" << event_field(event, "latency_ms");
    return out.str();
}

std::string local_window_reply(
    const std::vector<std::map<std::string, std::string>>& before,
    const std::map<std::string, std::string>& selected,
    const std::vector<std::map<std::string, std::string>>& after,
    const std::string& question,
    const std::string& target_time) {
    auto first_time = !before.empty() ? event_field(before.front(), "timestamp") : event_field(selected, "timestamp");
    auto last_time = !after.empty() ? event_field(after.back(), "timestamp") : event_field(selected, "timestamp");
    std::string prediction = event_field(selected, "prediction");
    std::string confidence = event_field(selected, "confidence");
    std::string severity = event_field(selected, "severity");
    std::size_t before_non_normal = 0;
    std::size_t after_non_normal = 0;
    for (const auto& event : before) {
        if (lower_copy(event_field(event, "prediction")) != "normal") {
            ++before_non_normal;
        }
    }
    for (const auto& event : after) {
        if (lower_copy(event_field(event, "prediction")) != "normal") {
            ++after_non_normal;
        }
    }

    std::ostringstream out;
    out << "Incident Summary\n";
    out << "──────────────────────────────────────────────────────────\n\n";
    out << "Between " << first_time << " and " << last_time
        << " the monitored IIoT network moved from baseline traffic into sustained suspicious activity.\n\n";
    if (before_non_normal > 0) {
        out << "The first indicators appeared before the selected event, where traffic began deviating from the normal communication profile. ";
        out << "During this period " << before_non_normal << " of the prior packets were already classified as non-normal, suggesting reconnaissance or probing activity.\n\n";
    } else {
        out << "The selected event appears to be the first clear deviation from baseline traffic, with little prior abnormal activity in the local window.\n\n";
    }

    out << "At " << target_time << " the local AI engine classified the current flow as "
        << prediction << " with " << confidence << " confidence. ";
    out << "This event marks the point where the accumulated evidence crossed the detection threshold and was treated as an active attack rather than an isolated anomaly.\n\n";

    if (after_non_normal > 0) {
        out << "Traffic immediately following the selected event continues to show the same behavioural pattern, indicating the attack was still ongoing after detection.\n\n";
    } else {
        out << "Traffic immediately following the selected event returned toward the baseline profile, suggesting the activity may have been brief or contained.\n\n";
    }

    out << "Overall Assessment\n\n";
    if (lower_copy(prediction) == "normal") {
        out << "The surrounding traffic is consistent with normal operation. No active attack is evident in this window.\n\n";
    } else {
        out << "The surrounding traffic suggests a coordinated attack that developed progressively over multiple observations rather than an isolated malicious packet. ";
        out << "Operators should investigate the source responsible for the preceding reconnaissance activity, as those events likely represent the beginning of the attack chain.\n\n";
    }

    out << "Selected severity: " << severity << ".\n";
    out << "Question: " << question;
    return out.str();
}

std::map<std::string, std::string> make_event_map(
    std::size_t sequence,
    const FeatureRecord& record,
    const Prediction& prediction) {
    std::string lower_prediction = lower_copy(prediction.label);
    std::string severity = "Critical";
    int threat_score = 90;
    if (lower_prediction == "normal") {
        severity = "Low";
        threat_score = 10;
    } else if (lower_prediction == "scanning" || lower_prediction == "probe" || lower_prediction == "discovering_resources") {
        severity = "Medium";
        threat_score = 35;
    } else if (lower_prediction == "dos" || lower_prediction == "backdoor" || lower_prediction == "mitm" || lower_prediction == "c&c") {
        severity = "High";
        threat_score = 65;
    }
    threat_score = static_cast<int>(threat_score * std::max(0.25, std::min(prediction.confidence, 1.0)));
    threat_score = std::max(1, std::min(threat_score, 100));

    std::map<std::string, std::string> event{
        {"sequence", std::to_string(sequence)},
        {"timestamp", record.timestamp},
        {"source_timestamp", record.source_timestamp},
        {"prediction", prediction.label},
        {"confidence", std::to_string(prediction.confidence)},
        {"latency_ms", std::to_string(prediction.latency_ms)},
        {"source", record.source},
        {"raw_label", record.label},
        {"severity", severity},
        {"threat_score", std::to_string(threat_score)},
        {"features", "{}"},
    };
    return event;
}

std::optional<ContextWindow> build_dataset_context_window(const Runtime& runtime, const std::string& target_time) {
    CsvDataset dataset(runtime.prepared_dataset_path());
    std::vector<std::map<std::string, std::string>> before;
    std::vector<std::map<std::string, std::string>> selected;
    std::vector<std::map<std::string, std::string>> after;
    FeatureRecord record;
    std::size_t sequence = 0;
    bool found = false;

    while (dataset.next(record)) {
        ++sequence;
        auto prediction = runtime.predict(record);
        auto event = make_event_map(sequence, record, prediction);

        if (!found) {
            if (record.timestamp < target_time) {
                before.push_back(event);
                if (before.size() > 10) {
                    before.erase(before.begin());
                }
                continue;
            }
            found = true;
            selected.push_back(event);
            continue;
        }

        if (after.size() < 10) {
            after.push_back(event);
        } else {
            break;
        }
    }

    if (!found) {
        if (before.empty()) {
            return std::nullopt;
        }
        selected.push_back(before.back());
        before.pop_back();
    }

    ContextWindow window;
    window.before = std::move(before);
    window.selected = std::move(selected);
    window.after = std::move(after);
    return window;
}

std::string extract_json_string_field(const std::string& body, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    std::size_t pos = body.find(needle);
    if (pos == std::string::npos) {
        return {};
    }
    pos = body.find(':', pos);
    if (pos == std::string::npos) {
        return {};
    }
    pos = body.find('"', pos);
    if (pos == std::string::npos) {
        return {};
    }
    ++pos;

    std::string out;
    bool escaped = false;
    for (; pos < body.size(); ++pos) {
        char ch = body[pos];
        if (escaped) {
            switch (ch) {
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                default: out.push_back(ch); break;
            }
            escaped = false;
            continue;
        }
        if (ch == '\\') {
            escaped = true;
            continue;
        }
        if (ch == '"') {
            break;
        }
        out.push_back(ch);
    }
    return out;
}

std::string read_file(const std::string& path) {
    std::ifstream input(path);
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return buffer.str();
}

std::string write_temp_file(const std::string& contents, const std::string& prefix) {
    std::filesystem::path temp_dir = std::filesystem::temp_directory_path();
    std::string pattern = (temp_dir / (prefix + "XXXXXX")).string();
    std::vector<char> mutable_pattern(pattern.begin(), pattern.end());
    mutable_pattern.push_back('\0');
    int fd = mkstemp(mutable_pattern.data());
    if (fd < 0) {
        throw std::runtime_error("failed to create temp file");
    }
    std::ofstream output(mutable_pattern.data(), std::ios::trunc);
    output << contents;
    output.close();
    ::close(fd);
    return mutable_pattern.data();
}

std::string run_curl_json(const std::string& json_body, const std::string& api_key) {
    std::string request_path = write_temp_file(json_body, "sentinelrt-gemini-req-");
    std::string response_path = write_temp_file("", "sentinelrt-gemini-resp-");
    std::string command = "curl -sS -X POST https://generativelanguage.googleapis.com/v1beta/interactions"
        " -H " + shell_escape("x-goog-api-key: " + api_key) +
        " -H " + shell_escape("Content-Type: application/json") +
        " --data-binary @" + shell_escape(request_path) +
        " -o " + shell_escape(response_path);
    int rc = std::system(command.c_str());
    if (rc != 0) {
        std::filesystem::remove(request_path);
        std::filesystem::remove(response_path);
        throw std::runtime_error("curl invocation failed");
    }
    std::string response = read_file(response_path);
    std::filesystem::remove(request_path);
    std::filesystem::remove(response_path);
    return response;
}

std::string local_operator_reply(const RuntimeSnapshot& state, const std::string& question) {
    std::ostringstream out;
    out << "Current time: " << (state.current_time.empty() ? state.last_update : state.current_time) << "\n";
    out << "Current label: " << state.current_prediction << " (" << std::fixed << std::setprecision(1)
        << state.current_confidence * 100.0 << "%)\n";
    out << "Why it matters: the latest replayed event was classified locally and should be checked against prior traffic.\n";
    out << "Next action: inspect the source host, compare with recent events, and decide whether to isolate the device.\n";
    out << "Question: " << question;
    return out.str();
}

std::string event_field(const std::map<std::string, std::string>& event, const std::string& key);

std::size_t parse_sequence_value(const std::map<std::string, std::string>& event) {
    auto it = event.find("sequence");
    if (it == event.end()) {
        return 0;
    }
    try {
        return static_cast<std::size_t>(std::stoull(it->second));
    } catch (...) {
        return 0;
    }
}

std::string event_field(const std::map<std::string, std::string>& event, const std::string& key) {
    auto it = event.find(key);
    if (it == event.end()) {
        return {};
    }
    return it->second;
}

std::string build_story(
    const std::map<std::string, std::string>& selected,
    const std::vector<std::map<std::string, std::string>>& before,
    const std::vector<std::map<std::string, std::string>>& after) {
    std::ostringstream out;
    std::string prediction = event_field(selected, "prediction");
    std::string severity = event_field(selected, "severity");
    std::string confidence = event_field(selected, "confidence");
    std::string current_time = event_field(selected, "timestamp");
    std::string features = event_field(selected, "features");

    std::size_t before_attack = 0;
    std::size_t after_attack = 0;
    for (const auto& event : before) {
        auto label = lower_copy(event_field(event, "prediction"));
        if (label != "normal") {
            ++before_attack;
        }
    }
    for (const auto& event : after) {
        auto label = lower_copy(event_field(event, "prediction"));
        if (label != "normal") {
            ++after_attack;
        }
    }

    out << "At " << current_time << " the engine flagged " << prediction
        << " with confidence " << confidence << ". ";
    out << "The " << before.size() << " packets before this point contained " << before_attack
        << " non-normal predictions, and the " << after.size() << " packets after it contained "
        << after_attack << ". ";
    out << "Selected event severity: " << severity << ". ";
    if (!features.empty()) {
        out << "Feature snapshot: " << features << ". ";
    }
    if (lower_copy(prediction) == "normal") {
        out << "This looks like baseline traffic rather than an active intrusion.";
    } else {
        out << "The local model prioritized this event because the feature pattern diverged from nearby traffic.";
    }
    return out.str();
}

std::string json_event_array(const std::vector<std::map<std::string, std::string>>& events) {
    std::ostringstream out;
    out << "[";
    for (std::size_t i = 0; i < events.size(); ++i) {
        if (i != 0) {
            out << ",";
        }
        out << "{";
        bool first = true;
        for (const auto& [key, value] : events[i]) {
            if (!first) {
                out << ",";
            }
            first = false;
            out << "\"" << escape_json(key) << "\":\"" << escape_json(value) << "\"";
        }
        out << "}";
    }
    out << "]";
    return out.str();
}

} // namespace

std::string WebServer::url_decode(const std::string& value) {
    std::string out;
    out.reserve(value.size());
    for (std::size_t i = 0; i < value.size(); ++i) {
        char ch = value[i];
        if (ch == '%' && i + 2 < value.size()) {
            std::string hex = value.substr(i + 1, 2);
            char decoded = static_cast<char>(std::strtol(hex.c_str(), nullptr, 16));
            out.push_back(decoded);
            i += 2;
        } else if (ch == '+') {
            out.push_back(' ');
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

std::string WebServer::extract_query_param(const std::string& path, const std::string& key) {
    auto query_pos = path.find('?');
    if (query_pos == std::string::npos) {
        return {};
    }
    std::string query = path.substr(query_pos + 1);
    std::string marker = key + "=";
    std::size_t start = 0;
    while (start < query.size()) {
        std::size_t end = query.find('&', start);
        if (end == std::string::npos) {
            end = query.size();
        }
        std::string part = query.substr(start, end - start);
        if (part.rfind(marker, 0) == 0) {
            return url_decode(part.substr(marker.size()));
        }
        start = end + 1;
    }
    return {};
}

WebServer::WebServer(Runtime& runtime, std::string host, int port)
    : runtime_(runtime), host_(std::move(host)), port_(port) {}

std::string WebServer::render_state_json() const {
    auto state = runtime_.snapshot();
    std::ostringstream out;
    out << "{"
        << "\"status\":\"" << escape_json(state.status) << "\","
        << "\"capture_status\":\"" << escape_json(state.capture_status) << "\","
        << "\"inference_status\":\"" << escape_json(state.inference_status) << "\","
        << "\"logger_status\":\"" << escape_json(state.logger_status) << "\","
        << "\"dashboard_status\":\"" << escape_json(state.dashboard_status) << "\","
        << "\"current_sequence\":" << state.current_sequence << ","
        << "\"current_prediction\":\"" << escape_json(state.current_prediction) << "\","
        << "\"current_confidence\":" << state.current_confidence << ","
        << "\"current_latency_ms\":" << state.current_latency_ms << ","
        << "\"processed_records\":" << state.processed_records << ","
        << "\"total_attacks\":" << state.total_attacks << ","
        << "\"attack_rate\":" << state.attack_rate << ","
        << "\"throughput_rps\":" << state.throughput_rps << ","
        << "\"current_time\":\"" << escape_json(state.current_time) << "\","
        << "\"current_severity\":\"" << escape_json(state.current_severity) << "\","
        << "\"current_threat_score\":" << state.current_threat_score << ","
        << "\"most_common_attack\":\"" << escape_json(state.most_common_attack) << "\","
        << "\"actual_distribution\":" << json_map(state.actual_distribution) << ","
        << "\"predicted_distribution\":" << json_map(state.predicted_distribution) << ","
        << "\"predicted_latency_sum\":" << json_double_map(state.predicted_latency_sum) << ","
        << "\"predicted_latency_count\":" << json_map(state.predicted_latency_count) << ","
        << "\"queued_records\":" << state.queued_records << ","
        << "\"last_update\":\"" << escape_json(state.last_update) << "\","
        << "\"recent_events\":" << json_event_array(state.recent_events)
        << "}";
    return out.str();
}

std::string WebServer::render_dashboard() const {
    auto state = runtime_.snapshot();
    std::ostringstream out;
    out << "<!doctype html><html lang='en'><head><meta charset='utf-8'/>"
        << "<meta name='viewport' content='width=device-width, initial-scale=1'/>"
        << "<title>SentinelRT</title>"
        << "<style>"
        << "body{font-family:'Times New Roman',Times,serif;margin:0;color:#cfd7df;background:#0a0f14;font-size:13px;overflow:hidden}"
        << ".shell{max-width:1660px;height:100vh;margin:0 auto;padding:14px;box-sizing:border-box;display:flex;flex-direction:column;gap:12px}"
        << ".topbar{display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border:1px solid #223140;background:#0c131a;border-radius:0;flex:0 0 auto}"
        << ".top-left{display:flex;align-items:center;gap:10px}"
        << "h1{font-size:22px;margin:0;color:#44d87f;letter-spacing:.2px}"
        << ".subtitle{color:#8a98a6;font-size:12px;margin-top:2px}"
        << ".top-status{display:flex;gap:14px;align-items:flex-end;color:#b3bec8;font-size:11px}"
        << ".top-status .label{display:block;color:#7f8c98;font-size:9px;text-transform:uppercase;letter-spacing:1px}"
        << ".menu-toggle{border:1px solid #223140;background:#081019;color:#d8dde5;padding:8px 10px;cursor:pointer;font-family:inherit;border-radius:0}"
        << ".menu-toggle:hover{background:#122033}"
        << ".grid{display:grid;grid-template-columns:280px minmax(0,1fr) 340px;gap:12px;flex:1 1 auto;min-height:0}"
        << ".stack{display:contents}"
        << ".grid > .stack:first-child .card:nth-child(2){display:none}"
        << ".grid > .stack:last-child{display:none}"
        << ".card{background:#0c131a;border:1px solid #223140;border-radius:0;box-shadow:none}"
        << ".card-pad{padding:10px 12px}"
        << ".label{color:#8a98a6;text-transform:uppercase;font-size:9px;letter-spacing:1px}"
        << ".value{font-size:15px;color:#eef4fb;margin-top:3px;line-height:1.12;word-break:break-word;overflow-wrap:anywhere}"
        << ".muted{color:#7f90a3}"
        << ".mini{font-size:9px;color:#97a7b8}"
        << ".sidebar-title{color:#44d87f;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin-bottom:8px}"
        << ".sidebar-item{padding:7px 0;border-bottom:1px solid #223140}"
        << ".sidebar-item:last-child{border-bottom:0}"
        << ".sidebar-item .k{color:#7f8c98;font-size:9px;text-transform:uppercase}"
        << ".sidebar-item .v{color:#e4ebf3;margin-top:2px;word-break:break-word;overflow-wrap:anywhere}"
        << ".section-title{color:#dfe7ee;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin-bottom:8px}"
        << ".table-wrap{overflow:hidden;border:1px solid #223140;border-radius:0}"
        << ".main-table{height:calc(100vh - 375px)}"
        << "table{border-collapse:collapse;width:100%;background:#0a1118;table-layout:fixed}"
        << "th,td{border-bottom:1px solid #223140;padding:7px 8px;text-align:left;vertical-align:top;word-break:break-word;overflow-wrap:anywhere}"
        << "th{color:#8b98a3;background:#0c131a;font-size:9px;text-transform:uppercase;letter-spacing:1px;position:sticky;top:0}"
        << "td{color:#d8dde5;font-size:10px}"
        << ".event-row:hover{background:#101a25}"
        << ".badge{display:inline-block;padding:1px 7px;border-radius:0;font-size:10px;border:1px solid #2a3948;text-transform:uppercase}"
        << ".badge.low{color:#44d87f;background:#0d1713}"
        << ".badge.medium{color:#f0b33b;background:#17130b}"
        << ".badge.high{color:#ff8a3d;background:#1b110d}"
        << ".badge.critical{color:#ff6969;background:#1c0f10}"
        << ".side-note{font-size:11px;color:#cfd8e3;line-height:1.45}"
        << ".menu-drawer{position:fixed;inset:0;display:none;z-index:50;background:rgba(0,0,0,.35)}"
        << ".menu-drawer.open{display:block}"
        << ".menu-panel{position:absolute;top:14px;left:14px;width:min(360px,calc(100vw - 28px));height:calc(100vh - 28px);background:#0b1118;border:1px solid #223140;box-sizing:border-box;display:flex;flex-direction:column}"
        << ".menu-head{display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-bottom:1px solid #223140;background:#0c131a}"
        << ".menu-body{flex:1;overflow:auto;padding:10px 12px}"
        << ".menu{display:flex;flex-direction:column;gap:6px;margin-bottom:10px}"
        << ".menu button{width:100%;text-align:left;border:1px solid #223140;background:#081019;color:#d8dde5;padding:7px 8px;cursor:pointer;font-family:inherit;border-radius:0}"
        << ".menu button:hover{background:#122033}"
        << ".samples{display:grid;grid-template-columns:1fr;gap:8px;padding-right:2px}"
        << ".sample{border:1px solid #223140;background:#081019;padding:8px 9px}"
        << ".sample h4{margin:0 0 4px 0;color:#dfe7ee;font-size:9px;text-transform:uppercase;letter-spacing:1px;line-height:1.2}"
        << ".sample pre{margin:0;color:#c9d3de;font-size:9px;line-height:1.3;white-space:pre-wrap;word-break:break-word}"
        << ".btn{border:1px solid #2a3c52;background:#0b1622;color:#d8dde5;padding:6px 10px;cursor:pointer;font-family:inherit;border-radius:8px}"
        << ".btn:hover{background:#122033}"
        << ".assistant-fab{position:fixed;right:0;top:50%;transform:translateY(-50%);z-index:30;border:1px solid #2f4560;background:#0d1b2a;color:#d8dde5;padding:12px 10px;cursor:pointer;border-radius:0 0 0 0;box-shadow:none;writing-mode:vertical-rl;text-orientation:mixed;letter-spacing:1px}"
        << ".assistant-modal{display:none;position:fixed;inset:0;background:rgba(0,0,0,.35);z-index:40;align-items:flex-end;justify-content:flex-end;padding:16px}"
        << ".assistant-modal.open{display:flex}"
        << ".assistant-panel{width:min(460px,100%);height:min(72vh,760px);background:#0a1118;border:1px solid #223140;border-radius:0;display:flex;flex-direction:column;box-shadow:none}"
        << ".assistant-head{display:flex;justify-content:space-between;align-items:center;padding:8px 10px;border-bottom:1px solid #223140;background:#0c131a;border-radius:0}"
        << ".assistant-chat{flex:1;overflow:auto;padding:10px;background:#081019}"
        << ".msg{border:1px solid #223140;background:#0c131a;padding:7px 9px;margin:0 0 8px 0;border-radius:0}"
        << ".msg.user{background:#10263a;border-color:#2d4864}"
        << ".msg .meta{display:block;color:#7f90a3;font-size:9px;margin-bottom:4px;text-transform:uppercase;letter-spacing:1px}"
        << ".chatbar{display:flex;gap:8px;padding:10px;border-top:1px solid #223140;background:#0c131a;border-radius:0}"
        << ".chatbar input{flex:1;font-family:inherit;padding:8px;border:1px solid #2a3948;background:#071019;color:#d8dde5;border-radius:0}"
        << ".chatbar button,.assistant-head button,.assistant-fab,.btn,pre,.mono{font-family:inherit}"
        << ".mono{white-space:pre-wrap}"
        << "</style></head><body>"
        << "<div class='menu-drawer' id='menu-drawer' onclick='if(event.target===this){closeMenu();}'>"
        << "<div class='menu-panel'><div class='menu-head'><div>Menu</div><button class='btn' onclick='closeMenu()'>close</button></div><div class='menu-body'><div class='menu'><button onclick='showHome()'>Home</button><button onclick='showServices()'>Services</button><button onclick='showLabelRef()'>Label Reference</button></div><div id='drawer-home' class='side-note'>Home keeps the main screen limited to Overview, Recent Events, and Assistant. Use Services to kill or restart components, and Label Reference for the dataset labels.</div><div id='drawer-services' style='display:none'></div><div id='drawer-labels' style='display:none'></div></div></div></div>"
        << "<div class='shell'>"
        << "<div class='topbar'><div class='top-left'><button class='menu-toggle' onclick='openMenu()'>menu</button><div><h1>SentinelRT</h1><div class='subtitle'>QNX Local AI • Intrusion Detection Gateway</div></div></div><div class='top-status'><div><span class='label'>Status</span><span id='status'>" << html_escape(state.status) << "</span></div><div><span class='label'>Current Time</span><div id='current-time'>" << html_escape(state.current_time) << "</div></div><div><span class='label'>Threat</span><div id='threat-score'>" << state.current_threat_score << "</div></div></div></div>"
        << "<div class='grid'>"
        << "<div class='card card-pad'><div class='sidebar-title'>Overview</div><div class='sidebar-item'><div class='k'>Processed</div><div class='v' id='processed'>" << state.processed_records << "</div></div><div class='sidebar-item'><div class='k'>Attack Rate</div><div class='v' id='attack-rate'>" << state.attack_rate << "</div></div><div class='sidebar-item'><div class='k'>Throughput</div><div class='v' id='throughput'>" << state.throughput_rps << "</div></div><div class='sidebar-item'><div class='k'>Avg Latency</div><div class='v' id='latency'>" << state.current_latency_ms << "</div></div></div>"
        << "<div class='card card-pad'><div class='section-title'>Recent Events</div><div class='table-wrap main-table'><table><thead><tr><th>time</th><th>seq</th><th>actual</th><th>predicted</th><th>conf</th><th>sev</th><th>latency</th></tr></thead><tbody id='events'></tbody></table></div></div>"
        << "<div class='card card-pad'><div class='section-title'>Assistant</div><div class='side-note'>Open the popup for incident summaries and timeline questions. This is the only scrollable interaction area.</div><div class='side-actions' style='margin-top:10px'><button class='btn' onclick='openAssistant()'>Open Assistant</button></div></div>"
        << "</div>"
        << "<div id='assistant-modal' class='assistant-modal'>"
        << "<div class='assistant-panel'>"
        << "<div class='assistant-head'><span>Operator Assistant</span><button onclick='closeAssistant()'>close</button></div>"
        << "<div id='assistant-chat' class='assistant-chat'></div>"
        << "<div class='chatbar'><input id='question' placeholder='Ask about 00:01:01 or what changed in the last 5 minutes' onkeydown='if(event.key===&quot;Enter&quot;){ask();}'/><button onclick='ask()'>send</button></div>"
        << "</div></div>"
        << "<template id='service-template'>"
        << "<div class='section-title'>Service Controls</div>"
        << "<div class='samples'>"
        << "<div class='sample'><h4>Capture</h4><pre id='svc-capture'></pre><div class='side-actions'><button class='btn' data-svc='capture' onclick='toggleService(this.dataset.svc)'>toggle</button></div></div>"
        << "<div class='sample'><h4>Inference</h4><pre id='svc-inference'></pre><div class='side-actions'><button class='btn' data-svc='inference' onclick='toggleService(this.dataset.svc)'>toggle</button></div></div>"
        << "<div class='sample'><h4>Logger</h4><pre id='svc-logger'></pre><div class='side-actions'><button class='btn' data-svc='logger' onclick='toggleService(this.dataset.svc)'>toggle</button></div></div>"
        << "<div class='sample'><h4>Dashboard</h4><pre id='svc-dashboard'></pre><div class='side-actions'><button class='btn' data-svc='dashboard' onclick='toggleService(this.dataset.svc)'>toggle</button></div></div>"
        << "</div>"
        << "</template>"
        << "<template id='label-ref-template'>"
        << "<div class='section-title'>Label Reference</div>"
        << "<div class='samples'>"
        << "<div class='sample'><h4>Normal</h4><pre>routine request/response traffic\nsteady device communication\nno attack pattern present</pre></div>"
        << "<div class='sample'><h4>BruteForce</h4><pre>same source repeats login attempts\nmany failures against one service\ncredential guessing behavior</pre></div>"
        << "<div class='sample'><h4>C&amp;C</h4><pre>beaconing to a control server\nperiodic outbound callbacks\nremote command channel pattern</pre></div>"
        << "<div class='sample'><h4>Dictionary</h4><pre>many username/password pairs tried\nbursts of failed auth attempts\nwordlist-driven login attack</pre></div>"
        << "<div class='sample'><h4>Discovering_resources</h4><pre>host enumerates services and hosts\nprobing known assets/endpoints\nresource discovery traffic</pre></div>"
        << "<div class='sample'><h4>Exfiltration</h4><pre>unusual outbound data transfer\nlarge egress to external host\ninformation leaving the network</pre></div>"
        << "<div class='sample'><h4>Fake_notification</h4><pre>forged alerts or control messages\nunsolicited status updates\nfalse operator notification</pre></div>"
        << "<div class='sample'><h4>False_data_injection</h4><pre>crafted payload alters telemetry\nsensor values tampered in transit\nfalse process data delivered</pre></div>"
        << "<div class='sample'><h4>Generic_scanning</h4><pre>single host probes many ports/hosts\nsequential SYN or UDP sweep\nbroad service enumeration</pre></div>"
        << "<div class='sample'><h4>MQTT_cloud_broker_subscription</h4><pre>MQTT subscribe/publish to broker\ntopic activity on cloud bridge\nbroker subscription pattern</pre></div>"
        << "<div class='sample'><h4>MitM</h4><pre>attacker sits between peers\nrelays or alters traffic in flight\nproxy-style interception</pre></div>"
        << "<div class='sample'><h4>Modbus_register_reading</h4><pre>repeated register read requests\nPLC state polling traffic\nmodbus function 03/04 pattern</pre></div>"
        << "<div class='sample'><h4>RDOS</h4><pre>recon activity followed by DoS\nprobing then flood behavior\nattack escalates from discovery</pre></div>"
        << "<div class='sample'><h4>Reverse_shell</h4><pre>outbound callback to operator host\ninteractive command session pattern\nshell control over network</pre></div>"
        << "<div class='sample'><h4>Scanning_vulnerability</h4><pre>service probing for weak points\nversion checks and exploit tests\nvulnerability discovery pattern</pre></div>"
        << "<div class='sample'><h4>TCP Relay</h4><pre>traffic forwarded through an intermediary\nrelay host mirrors sessions\nproxy or pivot activity</pre></div>"
        << "<div class='sample'><h4>crypto-ransomware</h4><pre>encrypted file activity and writes\nsuspicious command traffic\nhost under ransomware behavior</pre></div>"
        << "<div class='sample'><h4>fuzzing</h4><pre>malformed or random payloads\nprotocol edge-case generation\ninput mutation traffic</pre></div>"
        << "<div class='sample'><h4>insider_malcious</h4><pre>internal host does suspicious access\nunauthorized movement or exports\nabuse from inside the network</pre></div>"
        << "</div>"
        << "</template>"
        << "<script>"
        << "function openMenu(){document.getElementById('menu-drawer').classList.add('open');showHome();}"
        << "function closeMenu(){document.getElementById('menu-drawer').classList.remove('open');}"
        << "function showHome(){document.getElementById('drawer-home').style.display='block';document.getElementById('drawer-labels').style.display='none';}"
        << "function showServices(){const dst=document.getElementById('drawer-services');if(dst){dst.innerHTML=document.getElementById('service-template').innerHTML;dst.style.display='block';document.getElementById('drawer-home').style.display='none';document.getElementById('drawer-labels').style.display='none';renderServices(window.__state||{});}}"
        << "function showLabelRef(){const dst=document.getElementById('drawer-labels');if(dst){dst.innerHTML=document.getElementById('label-ref-template').innerHTML;dst.style.display='block';document.getElementById('drawer-home').style.display='none';document.getElementById('drawer-services').style.display='none';}}"
        << "function openAssistant(){document.getElementById('assistant-modal').classList.add('open');document.getElementById('question').focus();}"
        << "function closeAssistant(){document.getElementById('assistant-modal').classList.remove('open');}"
        << "function appendMessage(role,text,meta){const box=document.getElementById('assistant-chat');const item=document.createElement('div');item.className='msg '+role;item.innerHTML='<span class=\"meta\">'+(meta||role)+'</span><div class=\"mono\"></div>';item.querySelector('div').textContent=text;box.appendChild(item);box.scrollTop=box.scrollHeight;return item.querySelector('div');}"
        << "function rowHtml(e){const t=(e.timestamp||'');return '<tr class=\"event-row\"><td>'+t+'</td><td>'+(e.sequence||'')+'</td><td>'+(e.raw_label||'')+'</td><td>'+(e.prediction||'')+'</td><td>'+(e.confidence||'')+'</td><td><span class=\"badge '+((e.severity||'').toLowerCase())+'\">'+(e.severity||'')+'</span></td><td>'+(e.latency_ms||'')+'</td></tr>';}"
        << "function serviceBadge(value){return '<span class=\"badge '+(value==='running'?'low':'critical')+'\">'+value+'</span>';}"
        << "function renderServices(s){const ids=['capture','inference','logger','dashboard'];const box=document.getElementById('drawer-services');if(!box){return;}const html=(ids.map(function(id){const status=(s[id+'_status']||'stopped');const action=(status==='running'?'kill':'restart');return '<div class=\"sample\"><h4>'+id+'</h4><pre>'+status+'</pre><div class=\"side-actions\"><button class=\"btn\" data-svc=\"'+id+'\" onclick=\"toggleService(this.dataset.svc)\">'+action+'</button></div></div>';}).join(''));box.innerHTML='<div class=\"section-title\">Service Controls</div><div class=\"samples\">'+html+'</div>';}"
        << "async function toggleService(name){await fetch('/api/service?name='+encodeURIComponent(name)+'&action=toggle');await refresh();showServices();}"
        << "function setText(id,value){const el=document.getElementById(id);if(el){el.textContent=value;}}"
        << "async function refresh(){const r=await fetch('/api/state');const s=await r.json();"
        << "window.__state=s;"
        << "setText('status',s.status);"
        << "setText('prediction',s.current_prediction);"
        << "setText('confidence-text',(s.current_confidence*100).toFixed(1)+'%');"
        << "setText('processed',s.processed_records);"
        << "setText('attack-rate',(s.attack_rate*100).toFixed(1)+'%');"
        << "setText('throughput',(s.throughput_rps||0).toFixed(2)+' rec/s');"
        << "setText('latency',(s.current_latency_ms||0).toFixed(3)+' ms');"
        << "setText('current-time',s.current_time||'');"
        << "setText('severity',s.current_severity||'');"
        << "setText('threat-score',s.current_threat_score||0);"
        << "setText('most-common',s.most_common_attack||'');"
        << "const confBar=document.getElementById('confidence-bar');if(confBar){confBar.style.width=Math.max(0,Math.min(100,s.current_confidence*100))+'%';}"
        << "const events=document.getElementById('events');if(events){events.innerHTML=(s.recent_events||[]).slice(0,9).map(rowHtml).join('');}"
        << "const drawer=document.getElementById('drawer-services');if(drawer&&drawer.style.display!=='none'){renderServices(s);}}"
        << "async function ask(){const input=document.getElementById('question');const q=input.value.trim();if(!q){return;}appendMessage('user',q,'you');input.value='';const pending=appendMessage('assistant','Thinking...','SentinelRT');const r=await fetch('/api/assistant?question='+encodeURIComponent(q));const s=await r.json();pending.textContent=s.answer||s.error||'No answer';pending.parentElement.querySelector('.meta').textContent=s.source||'assistant';}"
        << "refresh();setInterval(refresh,1000);"
        << "</script></body></html>";
    return out.str();
}

std::string WebServer::render_context_json(const std::string& sequence) const {
    auto state = runtime_.snapshot();
    std::size_t target_sequence = 0;
    try {
        target_sequence = static_cast<std::size_t>(std::stoull(sequence));
    } catch (...) {
        return "{\"allowed\":false,\"error\":\"invalid sequence\"}";
    }

    std::vector<std::map<std::string, std::string>> ordered = state.recent_events;
    std::sort(ordered.begin(), ordered.end(), [](const auto& left, const auto& right) {
        return parse_sequence_value(left) < parse_sequence_value(right);
    });

    auto match = std::find_if(ordered.begin(), ordered.end(), [target_sequence](const auto& event) {
        return parse_sequence_value(event) == target_sequence;
    });
    if (match == ordered.end()) {
        return "{\"allowed\":false,\"error\":\"event not found in history\"}";
    }

    std::size_t index = static_cast<std::size_t>(std::distance(ordered.begin(), match));
    std::size_t before_start = index > 10 ? index - 10 : 0;
    std::size_t after_end = std::min(ordered.size(), index + 11);

    std::vector<std::map<std::string, std::string>> before;
    std::vector<std::map<std::string, std::string>> after;
    for (std::size_t i = before_start; i < index; ++i) {
        before.push_back(ordered[i]);
    }
    for (std::size_t i = index + 1; i < after_end; ++i) {
        after.push_back(ordered[i]);
    }

    std::ostringstream out;
    out << "{"
        << "\"allowed\":true,"
        << "\"sequence\":" << target_sequence << ","
        << "\"selected\":" << json_event_array(std::vector<std::map<std::string, std::string>>{*match}) << ","
        << "\"before\":" << json_event_array(before) << ","
        << "\"after\":" << json_event_array(after) << ","
        << "\"story\":\"" << escape_json(build_story(*match, before, after)) << "\""
        << "}";
    return out.str();
}

std::string WebServer::render_assistant_json(const std::string& question) const {
    auto state = runtime_.snapshot();
    std::string current_time = state.current_time.empty() ? state.last_update : state.current_time;
    std::ostringstream out;
    std::optional<std::string> requested_time = extract_requested_time(question);

    if (question_mentions_future_time(question, current_time)) {
        out << "{"
            << "\"allowed\":false,"
            << "\"source\":\"policy\","
            << "\"current_time\":\"" << escape_json(current_time) << "\","
            << "\"answer\":\"Questions about future times are blocked.\""
            << "}";
        return out.str();
    }

    std::optional<ContextWindow> window;
    if (requested_time.has_value()) {
        window = build_dataset_context_window(runtime_, requested_time.value());
        if (!window.has_value()) {
            out << "{"
                << "\"allowed\":false,"
                << "\"source\":\"policy\","
                << "\"current_time\":\"" << escape_json(current_time) << "\","
                << "\"requested_time\":\"" << escape_json(requested_time.value()) << "\","
                << "\"answer\":\"The requested time is not available in the replay dataset.\""
                << "}";
            return out.str();
        }
    }

    auto fallback_answer = [&]() -> std::string {
        if (requested_time.has_value() && window.has_value()) {
            return local_window_reply(window->before, window->selected.front(), window->after, question, requested_time.value());
        }
        return local_operator_reply(state, question);
    };

    const char* api_key = std::getenv("GEMINI_API_KEY");
    if (api_key != nullptr && std::strlen(api_key) > 0) {
        std::ostringstream prompt;
        prompt << "You are the SentinelRT operator assistant.\n";
        prompt << "Current simulated time: " << current_time << "\n";
        prompt << "Only use events at or before the current simulated time.\n";
        prompt << "Write a structured incident summary with the headings 'Incident Summary' and 'Overall Assessment'.\n";
        prompt << "Explain the selected packet in plain English, summarize why it matters, recommend the next operator action, and describe the before/after packet window.\n";
        if (requested_time.has_value() && window.has_value()) {
            prompt << "Requested time: " << requested_time.value() << "\n";
            prompt << "Context before:\n";
            for (const auto& event : window->before) {
                prompt << "- " << event_brief(event) << "\n";
            }
            prompt << "Selected packet:\n- " << event_brief(window->selected.front()) << "\n";
            prompt << "Context after:\n";
            for (const auto& event : window->after) {
                prompt << "- " << event_brief(event) << "\n";
            }
        } else {
            prompt << "Recent events:\n";
            auto ordered = sort_events_by_sequence(state.recent_events);
            std::size_t start = ordered.size() > 20 ? ordered.size() - 20 : 0;
            for (std::size_t i = start; i < ordered.size(); ++i) {
                prompt << "- " << event_brief(ordered[i]) << "\n";
            }
        }
        prompt << "Question: " << question << "\n";
        prompt << "Answer:";

        std::ostringstream body;
        body << "{"
             << "\"model\":\"gemini-3.5-flash\","
             << "\"input\":\"" << escape_json(prompt.str()) << "\""
             << "}";

        try {
            std::string response = run_curl_json(body.str(), api_key);
            std::string answer = extract_json_string_field(response, "output_text");
            if (answer.empty()) {
                answer = extract_json_string_field(response, "outputText");
            }
            if (answer.empty()) {
                answer = fallback_answer();
            }
            out << "{"
                << "\"allowed\":true,"
                << "\"source\":\"gemini\","
                << "\"current_time\":\"" << escape_json(current_time) << "\","
                << "\"requested_time\":\"" << escape_json(requested_time.has_value() ? requested_time.value() : "") << "\","
                << "\"answer\":\"" << escape_json(answer) << "\""
                << "}";
            return out.str();
        } catch (...) {
            // fall back to local text
        }
    }

    out << "{"
        << "\"allowed\":true,"
        << "\"source\":\"local\","
        << "\"current_time\":\"" << escape_json(current_time) << "\","
        << "\"requested_time\":\"" << escape_json(requested_time.has_value() ? requested_time.value() : "") << "\","
        << "\"answer\":\"" << escape_json(fallback_answer()) << "\""
        << "}";
    return out.str();
}

void WebServer::handle_client(int client_fd) {
    char buffer[2048];
    ssize_t received = recv(client_fd, buffer, sizeof(buffer) - 1, 0);
    if (received <= 0) {
        ::close(client_fd);
        return;
    }
    buffer[received] = '\0';
    std::string request(buffer);
    std::string path = "/";
    auto first_line_end = request.find("\r\n");
    if (first_line_end != std::string::npos) {
        auto first_line = request.substr(0, first_line_end);
        auto method_end = first_line.find(' ');
        if (method_end != std::string::npos) {
            auto path_start = method_end + 1;
            auto path_end = first_line.find(' ', path_start);
            if (path_end != std::string::npos) {
                path = first_line.substr(path_start, path_end - path_start);
            }
        }
    }

    std::string body;
    std::string content_type = "text/plain";
    bool ok = true;
    if (path == "/" || path == "/index.html") {
        body = render_dashboard();
        content_type = "text/html; charset=utf-8";
    } else if (path == "/api/state") {
        body = render_state_json();
        content_type = "application/json";
    } else if (path.rfind("/api/context", 0) == 0) {
        body = render_context_json(extract_query_param(path, "sequence"));
        content_type = "application/json";
    } else if (path.rfind("/api/assistant", 0) == 0) {
        body = render_assistant_json(extract_query_param(path, "question"));
        content_type = "application/json";
    } else if (path.rfind("/api/service", 0) == 0) {
        std::string service = extract_query_param(path, "name");
        std::string action = extract_query_param(path, "action");
        bool current = runtime_.service_enabled(service);
        bool enabled = current;
        if (action == "toggle") {
            enabled = !current;
        } else if (action == "enable") {
            enabled = true;
        } else if (action == "disable") {
            enabled = false;
        }
        if (!service.empty()) {
            runtime_.set_service_enabled(service, enabled);
            body = render_state_json();
        } else {
            body = "{\"allowed\":false,\"error\":\"missing service name\"}";
        }
        content_type = "application/json";
    } else {
        ok = false;
        body = "not found";
    }

    std::ostringstream response;
    response << "HTTP/1.1 " << (ok ? "200 OK" : "404 Not Found") << "\r\n"
             << "Content-Type: " << content_type << "\r\n"
             << "Cache-Control: no-store, no-cache, must-revalidate\r\n"
             << "Pragma: no-cache\r\n"
             << "Content-Length: " << body.size() << "\r\n"
             << "Connection: close\r\n\r\n"
             << body;
    std::string text = response.str();
    send(client_fd, text.c_str(), text.size(), 0);
    ::close(client_fd);
}

void WebServer::serve() {
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        throw std::runtime_error("failed to create socket");
    }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port_));
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(server_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(server_fd);
        throw std::runtime_error("failed to bind port");
    }
    if (listen(server_fd, 16) < 0) {
        ::close(server_fd);
        throw std::runtime_error("failed to listen");
    }

    std::cout << "SentinelRT dashboard running at http://127.0.0.1:" << port_ << "/\n";

    while (true) {
        sockaddr_in client_addr{};
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(server_fd, reinterpret_cast<sockaddr*>(&client_addr), &client_len);
        if (client_fd < 0) {
            continue;
        }
        std::thread([this, client_fd]() { handle_client(client_fd); }).detach();
    }
}

} // namespace sentinelrt
