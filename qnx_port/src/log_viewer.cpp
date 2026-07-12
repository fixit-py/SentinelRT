#include "sentinelrt/log_viewer.hpp"

#include "sentinelrt/common.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <netinet/in.h>
#include <optional>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

extern "C" int close(int);

namespace sentinelrt {

namespace {

struct LogEvent {
    std::size_t sequence = 0;
    std::string timestamp;
    std::string sim_time;
    std::string source_timestamp;
    std::string prediction;
    std::string raw_label;
    std::string severity;
    double confidence = 0.0;
    double latency_ms = 0.0;
    int threat_score = 0;
};

struct ViewerState {
    std::string status = "loading";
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
    std::vector<LogEvent> recent_events;
    std::string last_update;
};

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

std::string extract_quoted_field(const std::string& body, const std::string& key) {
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

std::optional<double> extract_number_field(const std::string& body, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    std::size_t pos = body.find(needle);
    if (pos == std::string::npos) {
        return std::nullopt;
    }
    pos = body.find(':', pos);
    if (pos == std::string::npos) {
        return std::nullopt;
    }
    ++pos;
    while (pos < body.size() && std::isspace(static_cast<unsigned char>(body[pos]))) {
        ++pos;
    }
    std::size_t end = pos;
    while (end < body.size()) {
        char ch = body[end];
        if (!(std::isdigit(static_cast<unsigned char>(ch)) || ch == '.' || ch == '-' || ch == '+' || ch == 'e' || ch == 'E')) {
            break;
        }
        ++end;
    }
    try {
        return std::stod(body.substr(pos, end - pos));
    } catch (...) {
        return std::nullopt;
    }
}

LogEvent parse_log_event(const std::string& line) {
    LogEvent event;
    if (auto seq = extract_number_field(line, "sequence"); seq.has_value()) {
        event.sequence = static_cast<std::size_t>(seq.value());
    }
    event.timestamp = extract_quoted_field(line, "timestamp");
    event.sim_time = extract_quoted_field(line, "sim_time");
    event.source_timestamp = extract_quoted_field(line, "source_timestamp");
    event.prediction = extract_quoted_field(line, "prediction");
    event.raw_label = extract_quoted_field(line, "raw_label");
    event.severity = extract_quoted_field(line, "severity");
    if (auto conf = extract_number_field(line, "confidence"); conf.has_value()) {
        event.confidence = conf.value();
    }
    if (auto lat = extract_number_field(line, "latency_ms"); lat.has_value()) {
        event.latency_ms = lat.value();
    }
    if (auto score = extract_number_field(line, "threat_score"); score.has_value()) {
        event.threat_score = static_cast<int>(score.value());
    }
    return event;
}

std::vector<LogEvent> load_events(const std::string& path) {
    std::ifstream input(path);
    std::vector<LogEvent> events;
    if (!input.is_open()) {
        return events;
    }
    std::string line;
    while (std::getline(input, line)) {
        line = trim(line);
        if (line.empty()) {
            continue;
        }
        events.push_back(parse_log_event(line));
    }
    return events;
}

ViewerState build_state(const std::vector<LogEvent>& events) {
    ViewerState state;
    if (events.empty()) {
        return state;
    }
    state.status = "running";
    state.processed_records = events.size();
    state.current_sequence = events.back().sequence;
    state.current_prediction = events.back().prediction.empty() ? "-" : events.back().prediction;
    state.current_confidence = events.back().confidence;
    state.current_latency_ms = events.back().latency_ms;
    state.current_time = events.back().sim_time.empty() ? events.back().timestamp : events.back().sim_time;
    state.current_severity = events.back().severity.empty() ? "Low" : events.back().severity;
    state.current_threat_score = events.back().threat_score;
    state.last_update = events.back().timestamp;
    state.recent_events = events;
    if (state.recent_events.size() > 200) {
        state.recent_events.erase(state.recent_events.begin(), state.recent_events.end() - 200);
    }

    std::size_t attacks = 0;
    std::unordered_map<std::string, std::size_t> counts;
    for (const auto& event : events) {
        std::string prediction = event.prediction.empty() ? "-" : event.prediction;
        counts[prediction] += 1;
        state.predicted_distribution[prediction] += 1;
        state.predicted_latency_sum[prediction] += event.latency_ms;
        state.predicted_latency_count[prediction] += 1;
        if (!event.raw_label.empty()) {
            state.actual_distribution[event.raw_label] += 1;
        }
        if (lower_copy(prediction) != "normal") {
            ++attacks;
        }
    }
    state.total_attacks = attacks;
    state.attack_rate = static_cast<double>(attacks) / static_cast<double>(state.processed_records);
    state.most_common_attack = "-";
    std::size_t most_common = 0;
    for (const auto& [label, count] : counts) {
        if (count > most_common) {
            most_common = count;
            state.most_common_attack = label;
        }
    }
    state.throughput_rps = std::max(0.0, static_cast<double>(state.processed_records) / std::max(1.0, static_cast<double>(state.processed_records) * 0.2));
    return state;
}

std::string event_brief(const LogEvent& event) {
    std::ostringstream out;
    out << "seq=" << event.sequence
        << " time=" << (event.sim_time.empty() ? event.timestamp : event.sim_time)
        << " actual=" << event.raw_label
        << " predicted=" << event.prediction
        << " confidence=" << event.confidence
        << " severity=" << event.severity
        << " latency=" << event.latency_ms;
    return out.str();
}

std::vector<LogEvent> sorted_events(const std::vector<LogEvent>& events) {
    std::vector<LogEvent> ordered = events;
    std::sort(ordered.begin(), ordered.end(), [](const auto& left, const auto& right) {
        return left.sequence < right.sequence;
    });
    return ordered;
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
    }
    return std::nullopt;
}

bool question_mentions_future_time(const std::string& question, const std::string& current_time) {
    if (current_time.size() != 8) {
        return false;
    }
    std::istringstream input(question);
    std::string token;
    while (input >> token) {
        auto parsed = parse_clock_like_token(token);
        if (parsed.has_value() && parsed.value() > current_time) {
            return true;
        }
    }
    return false;
}

struct ContextWindow {
    std::vector<LogEvent> before;
    std::vector<LogEvent> selected;
    std::vector<LogEvent> after;
};

std::optional<ContextWindow> build_context_window(const std::vector<LogEvent>& events, const std::string& target_time) {
    auto ordered = sorted_events(events);
    if (ordered.empty()) {
        return std::nullopt;
    }
    std::optional<std::size_t> index;
    for (std::size_t i = 0; i < ordered.size(); ++i) {
        std::string time = ordered[i].sim_time.empty() ? ordered[i].timestamp : ordered[i].sim_time;
        if (time == target_time) {
            index = i;
            break;
        }
    }
    if (!index.has_value()) {
        for (std::size_t i = 0; i < ordered.size(); ++i) {
            std::string time = ordered[i].sim_time.empty() ? ordered[i].timestamp : ordered[i].sim_time;
            if (time > target_time) {
                index = i;
                break;
            }
        }
    }
    if (!index.has_value()) {
        index = ordered.size() - 1;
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

std::string local_window_reply(const std::vector<LogEvent>& before, const LogEvent& selected, const std::vector<LogEvent>& after, const std::string& question, const std::string& target_time) {
    std::size_t before_non_normal = 0;
    std::size_t after_non_normal = 0;
    for (const auto& event : before) {
        if (lower_copy(event.prediction) != "normal") {
            ++before_non_normal;
        }
    }
    for (const auto& event : after) {
        if (lower_copy(event.prediction) != "normal") {
            ++after_non_normal;
        }
    }

    std::ostringstream out;
    out << "Incident Summary\n";
    out << "──────────────────────────────────────────────────────────\n\n";
    out << "Between " << (before.empty() ? (selected.sim_time.empty() ? selected.timestamp : selected.sim_time) : (before.front().sim_time.empty() ? before.front().timestamp : before.front().sim_time))
        << " and " << (after.empty() ? (selected.sim_time.empty() ? selected.timestamp : selected.sim_time) : (after.back().sim_time.empty() ? after.back().timestamp : after.back().sim_time))
        << " the monitored IIoT network transitioned from baseline traffic into sustained malicious activity.\n\n";
    if (before_non_normal > 0) {
        out << "The first indicators appeared before the selected event, where traffic began deviating from the normal communication profile. ";
        out << "During this period multiple consecutive flows were already classified as non-normal, suggesting reconnaissance or probing activity.\n\n";
    } else {
        out << "The selected event appears to be the first clear deviation from baseline traffic, with little prior abnormal activity in the local window.\n\n";
    }

    out << "At " << target_time << " the local AI engine classified the current flow as "
        << selected.prediction << " with " << selected.confidence << " confidence. ";
    out << "This event marks the point at which the accumulated evidence crossed the detection threshold and was treated as an active attack rather than isolated anomalies.\n\n";

    if (after_non_normal > 0) {
        out << "Traffic immediately following the selected event continues to show the same behavioural pattern, indicating that the attack was still ongoing after detection.\n\n";
    } else {
        out << "Traffic immediately following the selected event returned toward the baseline profile, suggesting the activity may have been brief or contained.\n\n";
    }

    out << "Overall Assessment\n\n";
    if (lower_copy(selected.prediction) == "normal") {
        out << "The surrounding traffic is consistent with normal operation. No active attack is evident in this window.\n\n";
    } else {
        out << "The surrounding traffic suggests a coordinated attack that developed progressively over multiple observations rather than an isolated malicious event. ";
        out << "Operators should investigate the source responsible for the preceding reconnaissance activity, as those events likely represent the beginning of the attack chain.\n\n";
    }

    out << "Selected severity: " << selected.severity << ".\n";
    out << "Question: " << question;
    return out.str();
}

std::string local_operator_reply(const ViewerState& state, const std::string& question) {
    std::ostringstream out;
    out << "Current alert summary: " << state.current_prediction
        << " at " << state.current_time
        << ", confidence " << state.current_confidence
        << ", severity " << state.current_severity << ". ";
    out << "Processed " << state.processed_records << " records so far. ";
    out << "Ask about a specific simulated time to get a 10-packet-before and after incident report.";
    if (!question.empty()) {
        out << " Question: " << question;
    }
    return out.str();
}

std::string render_event_rows(const std::vector<LogEvent>& events) {
    std::ostringstream out;
    for (const auto& event : events) {
        out << "<tr>"
            << "<td>" << html_escape(event.sim_time.empty() ? event.timestamp : event.sim_time) << "</td>"
            << "<td>" << html_escape(event.raw_label) << "</td>"
            << "<td>" << html_escape(event.prediction) << "</td>"
            << "<td>" << std::fixed << std::setprecision(3) << event.confidence << "</td>"
            << "<td>" << std::fixed << std::setprecision(3) << event.latency_ms << "</td>"
            << "</tr>";
    }
    return out.str();
}

} // namespace

LogViewerServer::LogViewerServer(std::string log_path, std::string host, int port)
    : log_path_(std::move(log_path)), host_(std::move(host)), port_(port) {}

std::string LogViewerServer::url_decode(const std::string& value) {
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

std::string LogViewerServer::extract_query_param(const std::string& path, const std::string& key) {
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

std::string LogViewerServer::render_state_json() const {
    auto events = load_events(log_path_);
    auto state = build_state(events);
    std::ostringstream out;
    out << "{"
        << "\"status\":\"" << escape_json(state.status) << "\","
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
        << "\"queued_records\":0,"
        << "\"last_update\":\"" << escape_json(state.last_update) << "\","
        << "\"recent_events\":[";
    std::size_t count = std::min<std::size_t>(state.recent_events.size(), 200);
    for (std::size_t i = 0; i < count; ++i) {
        if (i != 0) {
            out << ",";
        }
        const auto& event = state.recent_events[state.recent_events.size() - count + i];
        out << "{"
            << "\"sequence\":" << event.sequence << ","
            << "\"timestamp\":\"" << escape_json(event.sim_time.empty() ? event.timestamp : event.sim_time) << "\","
            << "\"source_timestamp\":\"" << escape_json(event.source_timestamp) << "\","
            << "\"prediction\":\"" << escape_json(event.prediction) << "\","
            << "\"confidence\":" << event.confidence << ","
            << "\"latency_ms\":" << event.latency_ms << ","
            << "\"source\":\"log\","
            << "\"raw_label\":\"" << escape_json(event.raw_label) << "\","
            << "\"severity\":\"" << escape_json(event.severity) << "\","
            << "\"threat_score\":" << event.threat_score << ","
            << "\"features\":\"{}\""
            << "}";
    }
    out << "]}";
    return out.str();
}

std::string LogViewerServer::render_dashboard() const {
    auto events = load_events(log_path_);
    auto state = build_state(events);
    std::vector<LogEvent> recent = state.recent_events;
    if (recent.size() > 14) {
        recent.erase(recent.begin(), recent.end() - 14);
    }

    std::ostringstream out;
    out << "<!doctype html><html lang='en'><head><meta charset='utf-8'/>"
        << "<meta name='viewport' content='width=device-width, initial-scale=1'/>"
        << "<title>SentinelRT</title>"
        << "<style>"
        << "body{font-family:'Times New Roman',Times,serif;margin:0;color:#cfd7df;background:#0a0f14;font-size:13px;overflow:hidden}"
        << ".shell{max-width:1660px;height:100vh;margin:0 auto;padding:14px;box-sizing:border-box;display:flex;flex-direction:column;gap:12px}"
        << ".topbar{display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border:1px solid #223140;background:#0c131a;flex:0 0 auto}"
        << ".top-left{display:flex;align-items:center;gap:10px}"
        << "h1{font-size:22px;margin:0;color:#44d87f;letter-spacing:.2px}"
        << ".subtitle{color:#8a98a6;font-size:12px;margin-top:2px}"
        << ".top-status{display:flex;gap:14px;align-items:flex-end;color:#b3bec8;font-size:11px}"
        << ".top-status .label{display:block;color:#7f8c98;font-size:9px;text-transform:uppercase;letter-spacing:1px}"
        << ".menu-toggle{border:1px solid #223140;background:#081019;color:#d8dde5;padding:8px 10px;cursor:pointer;font-family:inherit}"
        << ".menu-toggle:hover{background:#122033}"
        << ".grid{display:grid;grid-template-columns:280px minmax(0,1fr) 340px;gap:12px;flex:1 1 auto;min-height:0}"
        << ".card{background:#0c131a;border:1px solid #223140;overflow:hidden}"
        << ".card-pad{padding:10px 12px}"
        << ".label{color:#8a98a6;text-transform:uppercase;font-size:9px;letter-spacing:1px}"
        << ".value{font-size:15px;color:#eef4fb;margin-top:3px;line-height:1.12;word-break:break-word;overflow-wrap:anywhere}"
        << ".muted{color:#7f90a3}"
        << ".sidebar-title{color:#44d87f;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px}"
        << ".overview-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px}"
        << ".metric{padding:8px 9px;border:1px solid #1d2a36;background:#091017}"
        << ".metric.full{grid-column:1 / -1}"
        << ".table-wrap{height:100%;overflow:auto}"
        << ".event-table{width:100%;border-collapse:collapse;font-size:11px}"
        << ".event-table th,.event-table td{padding:6px 6px;border-bottom:1px solid #1d2a36;text-align:left;white-space:nowrap}"
        << ".event-table th{position:sticky;top:0;background:#0c131a;color:#8a98a6;text-transform:uppercase;font-size:9px;letter-spacing:1px}"
        << ".assistant-log{height:calc(100% - 60px);overflow:auto;padding:10px 12px;display:flex;flex-direction:column;gap:8px}"
        << ".msg{border:1px solid #1d2a36;padding:8px 10px;background:#091017}"
        << ".msg.user{background:#0f1b26}"
        << ".msg .meta{font-size:9px;color:#7f90a3;margin-bottom:4px;text-transform:uppercase;letter-spacing:1px}"
        << ".assistant-input{display:flex;gap:6px;padding:10px 12px;border-top:1px solid #223140}"
        << ".assistant-input input{flex:1 1 auto;border:1px solid #223140;background:#081019;color:#eef4fb;padding:8px 9px;font-family:inherit;min-width:0}"
        << ".assistant-input button{border:1px solid #223140;background:#122033;color:#eef4fb;padding:8px 10px;cursor:pointer;font-family:inherit}"
        << ".assistant-input button:hover{background:#183149}"
        << ".menu-panel{position:fixed;top:14px;left:14px;width:300px;height:calc(100vh - 28px);background:#0b1118;border:1px solid #223140;transform:translateX(-110%);transition:transform .2s ease;z-index:40;display:flex;flex-direction:column}"
        << ".menu-panel.open{transform:translateX(0)}"
        << ".menu-head{display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-bottom:1px solid #223140}"
        << ".menu-body{padding:10px 12px;overflow:auto}"
        << ".menu{display:grid;grid-template-columns:1fr;gap:8px;margin-bottom:10px}"
        << ".menu button{border:1px solid #223140;background:#081019;color:#eef4fb;padding:8px 10px;cursor:pointer;font-family:inherit;text-align:left}"
        << ".menu button:hover{background:#122033}"
        << ".samples{display:grid;grid-template-columns:1fr;gap:8px}"
        << ".sample{border:1px solid #1d2a36;background:#091017;padding:8px 9px}"
        << ".sample h4{margin:0 0 4px;font-size:12px;color:#eef4fb}"
        << ".sample pre{margin:0;font-size:11px;white-space:pre-wrap;word-break:break-word;color:#cfd7df;font-family:inherit}"
        << ".side-note{font-size:11px;color:#aab6c1;line-height:1.35}"
        << ".overlay{position:fixed;inset:0;background:rgba(0,0,0,.28);z-index:35;display:none}"
        << ".overlay.open{display:block}"
        << ".assistant-modal{display:none;position:fixed;inset:0;background:rgba(0,0,0,.35);z-index:45;align-items:flex-end;justify-content:flex-end;padding:16px}"
        << ".assistant-modal.open{display:flex}"
        << ".assistant-box{width:min(640px,100%);max-height:86vh;background:#0b1118;border:1px solid #223140;display:flex;flex-direction:column}"
        << ".assistant-head{display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-bottom:1px solid #223140}"
        << ".assistant-title{font-size:12px;color:#eef4fb;text-transform:uppercase;letter-spacing:1px}"
        << ".btn{border:1px solid #223140;background:#081019;color:#eef4fb;padding:6px 8px;cursor:pointer;font-family:inherit}"
        << "</style></head><body>"
        << "<div id='overlay' class='overlay' onclick='closeMenu()'></div>"
        << "<div id='menu-drawer' class='menu-panel'>"
        << "<div class='menu-head'><div>Menu</div><button class='btn' onclick='closeMenu()'>close</button></div>"
        << "<div class='menu-body'>"
        << "<div class='menu'><button onclick='showHome()'>Home</button><button onclick='showLabelRef()'>Label Reference</button></div>"
        << "<div id='drawer-home' class='side-note'>The viewer reads the daemon log and keeps the home page limited to Overview, Recent Events, and Assistant.</div>"
        << "<div id='drawer-labels' style='display:none'></div>"
        << "</div></div>"
        << "<div class='assistant-modal' id='assistant-modal'>"
        << "<div class='assistant-box'>"
        << "<div class='assistant-head'><div class='assistant-title'>Operator Assistant</div><button class='btn' onclick='closeAssistant()'>close</button></div>"
        << "<div id='chat' class='assistant-log'></div>"
        << "<div class='assistant-input'><input id='question' placeholder='Ask about a time, e.g. What happened at 00:01:01?'/><button onclick='ask()'>send</button></div>"
        << "</div></div>"
        << "<div class='shell'>"
        << "<div class='topbar'><div class='top-left'><button class='menu-toggle' onclick='openMenu()'>menu</button><div><h1>SentinelRT</h1><div class='subtitle'>QNX daemon log viewer</div></div></div><div class='top-status'><div><span class='label'>Status</span><span id='status-top'>" << html_escape(state.status) << "</span></div><div><span class='label'>Current time</span><span id='current-time-top'>" << html_escape(state.current_time) << "</span></div></div></div>"
        << "<div class='grid'>"
        << "<div class='card'><div class='card-pad'><div class='sidebar-title'>Overview</div><div class='overview-grid'>"
        << "<div class='metric'><div class='label'>Processed</div><div class='value' id='processed'>" << state.processed_records << "</div></div>"
        << "<div class='metric'><div class='label'>Attack Rate</div><div class='value' id='attack-rate'>" << std::fixed << std::setprecision(1) << (state.attack_rate * 100.0) << "%</div></div>"
        << "<div class='metric'><div class='label'>Throughput</div><div class='value' id='throughput'>" << std::setprecision(2) << state.throughput_rps << " rec/s</div></div>"
        << "<div class='metric'><div class='label'>Avg Latency</div><div class='value' id='latency'>" << std::setprecision(3) << state.current_latency_ms << " ms</div></div>"
        << "<div class='metric full'><div class='label'>Prediction</div><div class='value' id='prediction'>" << html_escape(state.current_prediction) << "</div></div>"
        << "<div class='metric full'><div class='label'>Severity</div><div class='value' id='severity'>" << html_escape(state.current_severity) << " / " << state.current_threat_score << "</div></div>"
        << "</div></div></div>"
        << "<div class='card'><div class='card-pad' style='padding-bottom:0'><div class='sidebar-title'>Recent Events</div></div><div class='table-wrap'><table class='event-table'><thead><tr><th>Time</th><th>Actual</th><th>Predicted</th><th>Conf</th><th>Latency</th></tr></thead><tbody id='events'>" << render_event_rows(recent) << "</tbody></table></div></div>"
        << "<div class='card'><div class='card-pad'><div class='sidebar-title'>Assistant</div><div id='chatlog' class='assistant-log' style='height:calc(100vh - 220px);min-height:0;padding:0'>"
        << "<div class='msg'><div class='meta'>SentinelRT</div><div>Ask about a simulated time, e.g. <span class='muted'>What happened at 00:01:01?</span></div></div>"
        << "</div></div><div class='assistant-input'><input id='question-main' placeholder='Ask about the log'/><button onclick='askMain()'>send</button></div></div>"
        << "</div>"
        << "<template id='label-ref-template'><div class='sidebar-title'>Label Reference</div><div class='samples'>"
        << "<div class='sample'><h4>Normal</h4><pre>baseline telemetry and routine control traffic</pre></div>"
        << "<div class='sample'><h4>BruteForce</h4><pre>repeated login attempts across the same service endpoint</pre></div>"
        << "<div class='sample'><h4>C&C</h4><pre>beaconing to a remote command channel after compromise</pre></div>"
        << "<div class='sample'><h4>Dictionary</h4><pre>password guessing with a small rotating credential list</pre></div>"
        << "<div class='sample'><h4>Discovering_resources</h4><pre>probing hosts and enumerating reachable industrial services</pre></div>"
        << "<div class='sample'><h4>Exfiltration</h4><pre>bulk outbound transfer of unusual data volume to an external host</pre></div>"
        << "<div class='sample'><h4>Fake_notification</h4><pre>spoofed alert messages used to distract or mislead an operator</pre></div>"
        << "<div class='sample'><h4>False_data_injection</h4><pre>crafted readings injected to alter telemetry or mask reality</pre></div>"
        << "<div class='sample'><h4>Generic_scanning</h4><pre>sequential port or host sweep looking for exposed services</pre></div>"
        << "<div class='sample'><h4>MQTT_cloud_broker_subscription</h4><pre>unexpected subscription or topic activity against a broker path</pre></div>"
        << "<div class='sample'><h4>MitM</h4><pre>traffic interception between a device and its expected peer</pre></div>"
        << "<div class='sample'><h4>Modbus_register_reading</h4><pre>repeated register reads to map process state and memory layout</pre></div>"
        << "<div class='sample'><h4>RDOS</h4><pre>reconnaissance followed by denial-of-service style flooding</pre></div>"
        << "<div class='sample'><h4>Reverse_shell</h4><pre>target initiates a shell session back to the attacker</pre></div>"
        << "<div class='sample'><h4>Scanning_vulnerability</h4><pre>requests aimed at identifying a known service weakness</pre></div>"
        << "<div class='sample'><h4>TCP Relay</h4><pre>traffic being proxied or forwarded through an intermediate host</pre></div>"
        << "<div class='sample'><h4>crypto-ransomware</h4><pre>encryption activity or extortion workflow over the network</pre></div>"
        << "<div class='sample'><h4>fuzzing</h4><pre>malformed payloads sent to trigger parsing errors</pre></div>"
        << "<div class='sample'><h4>insider_malcious</h4><pre>trusted-user behaviour that deviates from policy or expected use</pre></div>"
        << "</div></template>"
        << "<script>"
        << "function openMenu(){document.getElementById('menu-drawer').classList.add('open');document.getElementById('overlay').classList.add('open');}"
        << "function closeMenu(){document.getElementById('menu-drawer').classList.remove('open');document.getElementById('overlay').classList.remove('open');}"
        << "function showHome(){document.getElementById('drawer-home').style.display='block';document.getElementById('drawer-labels').style.display='none';}"
        << "function showLabelRef(){const dst=document.getElementById('drawer-labels');dst.innerHTML=document.getElementById('label-ref-template').innerHTML;dst.style.display='block';document.getElementById('drawer-home').style.display='none';}"
        << "function openAssistant(){document.getElementById('assistant-modal').classList.add('open');document.getElementById('question').focus();}"
        << "function closeAssistant(){document.getElementById('assistant-modal').classList.remove('open');}"
        << "function appendMessage(container, who, text){const wrap=document.createElement('div');wrap.className='msg '+who;const meta=document.createElement('div');meta.className='meta';meta.textContent=who==='user'?'You':'SentinelRT';const body=document.createElement('div');body.textContent=text;wrap.appendChild(meta);wrap.appendChild(body);container.appendChild(wrap);container.scrollTop=container.scrollHeight;return body;}"
        << "async function askImpl(inputId, chatId){const input=document.getElementById(inputId);const q=input.value.trim();if(!q){return;}const chat=document.getElementById(chatId);appendMessage(chat,'user',q);input.value='';const pending=appendMessage(chat,'assistant','Thinking...');const r=await fetch('/api/assistant?question='+encodeURIComponent(q));const s=await r.json();pending.textContent=s.answer||s.error||'No answer';}"
        << "async function ask(){await askImpl('question','chat');openAssistant();}"
        << "async function askMain(){await askImpl('question-main','chatlog');}"
        << "async function refresh(){const r=await fetch('/api/state',{cache:'no-store'});const s=await r.json();document.getElementById('status-top').textContent=s.status||'-';document.getElementById('current-time-top').textContent=s.current_time||'-';document.getElementById('processed').textContent=s.processed_records||0;document.getElementById('attack-rate').textContent=((s.attack_rate||0)*100).toFixed(1)+'%';document.getElementById('throughput').textContent=(s.throughput_rps||0).toFixed(2)+' rec/s';document.getElementById('latency').textContent=(s.current_latency_ms||0).toFixed(3)+' ms';document.getElementById('prediction').textContent=s.current_prediction||'-';document.getElementById('severity').textContent=(s.current_severity||'-')+' / '+(s.current_threat_score||0);const rows=(s.recent_events||[]).map(function(ev){return '<tr><td>'+ev.timestamp+'</td><td>'+ev.raw_label+'</td><td>'+ev.prediction+'</td><td>'+Number(ev.confidence).toFixed(3)+'</td><td>'+Number(ev.latency_ms).toFixed(3)+'</td></tr>';}).join('');document.getElementById('events').innerHTML=rows;}"
        << "refresh();setInterval(refresh,1000);"
        << "</script></body></html>";
    return out.str();
}

std::string LogViewerServer::render_assistant_json(const std::string& question) const {
    auto events = load_events(log_path_);
    auto state = build_state(events);
    std::string current_time = state.current_time;
    auto requested_time = extract_requested_time(question);
    if (question_mentions_future_time(question, current_time)) {
        return "{\"allowed\":false,\"source\":\"policy\",\"current_time\":\"" + escape_json(current_time) + "\",\"answer\":\"Questions about future times are blocked.\"}";
    }
    std::optional<ContextWindow> window;
    if (requested_time.has_value()) {
        window = build_context_window(events, requested_time.value());
        if (!window.has_value()) {
            return "{\"allowed\":false,\"source\":\"policy\",\"current_time\":\"" + escape_json(current_time) + "\",\"requested_time\":\"" + escape_json(requested_time.value()) + "\",\"answer\":\"The requested time is not available in the replay log.\"}";
        }
    }

    std::string answer;
    if (requested_time.has_value() && window.has_value()) {
        answer = local_window_reply(window->before, window->selected.front(), window->after, question, requested_time.value());
    } else {
        answer = local_operator_reply(state, question);
    }
    return "{\"allowed\":true,\"source\":\"local\",\"current_time\":\"" + escape_json(current_time) + "\",\"requested_time\":\"" + escape_json(requested_time.has_value() ? requested_time.value() : "") + "\",\"answer\":\"" + escape_json(answer) + "\"}";
}

void LogViewerServer::handle_client(int client_fd) {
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
    } else if (path.rfind("/api/assistant", 0) == 0) {
        body = render_assistant_json(extract_query_param(path, "question"));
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

void LogViewerServer::serve() {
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
    std::cout << "SentinelRT log viewer running at http://127.0.0.1:" << port_ << "/\n";
    while (true) {
        int client_fd = accept(server_fd, nullptr, nullptr);
        if (client_fd < 0) {
            continue;
        }
        handle_client(client_fd);
    }
    ::close(server_fd);
}

} // namespace sentinelrt
