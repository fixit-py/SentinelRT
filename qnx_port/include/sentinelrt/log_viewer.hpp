#pragma once

#include <string>

namespace sentinelrt {

class LogViewerServer {
  public:
    LogViewerServer(std::string log_path, std::string host, int port);
    void serve();

  private:
    void handle_client(int client_fd);
    std::string render_dashboard() const;
    std::string render_state_json() const;
    std::string render_assistant_json(const std::string& question) const;
    static std::string url_decode(const std::string& value);
    static std::string extract_query_param(const std::string& path, const std::string& key);

    std::string log_path_;
    std::string host_;
    int port_;
};

} // namespace sentinelrt
