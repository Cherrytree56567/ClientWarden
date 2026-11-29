#pragma once
#include <string>
#include <map>
#include <functional>
#include <memory>
#include <regex>

namespace httplib {

    using Headers = std::multimap<std::string, std::string>;

    enum class Error {
        Success = 0, Unknown, Connection, BindIPAddress, Read, Write,
        ConnectionTimeout, ProxyConnection, SSLConnection,
        SSLLoadingCerts, SSLServerVerification,
    };

    struct Response {
        std::string version;
        int status = -1;
        std::string reason;
        Headers headers;
        Headers trailers;
        std::string body;
        std::string location; // Redirect location

        bool has_header(const std::string& key) const {
            return true;
        }

        std::string get_header_value(const std::string& key, const char* def = "", size_t id = 0) const {
            return "";
        }
    };

    class Result {
    public:
        Result() = default;
        Result(std::unique_ptr<Response> &&res, Error err,
                Headers &&request_headers = Headers{})
            : res_(std::move(res)), err_(err),
                request_headers_(std::move(request_headers)) {}

        operator bool() const { return res_ != nullptr && err_ == Error::Success; }
        const Response& value() const { return *res_; }
        const Response& operator*() const { return *res_; }
        const Response* operator->() const { return res_.get(); }
        Response* operator->() { return res_.get(); }
        Error error() const { return err_; }

        std::string body = "";

    private:
        std::unique_ptr<Response> res_;
        Error err_;
        Headers request_headers_;
    };

    /*
     * Avoiding the problem
     * plz fix at some point
    */
    struct Params : public std::multimap<std::string, std::string> {
        using std::multimap<std::string, std::string>::multimap;
    };

    struct UploadFormDataItem {
        std::string name;
        std::string content;
        std::string filename;
        std::string content_type;
    };

    using UploadFormDataItems = std::vector<UploadFormDataItem>;

    struct httplibData {
        Headers headers;
        Params params;
        UploadFormDataItems items;
        std::string url;
        std::string value;
        std::string type;
        std::string wsData = "{}\x1e";
        bool runWS = true;
    };

    inline httplibData g_h_data = httplibData();

    using ResponseHandler = std::function<bool(const Response&)>;
    using ContentReceiver = std::function<bool(const char*, size_t)>;
    using DownloadProgress = std::function<bool(uint64_t, uint64_t)>;

    class Client {
    public:
        Client(std::string baseURL) {}

        void set_default_headers(Headers headers);
        void set_connection_timeout(int timeout);
        void set_read_timeout(int timeout);

        Result Post(std::string url, Params headers, std::string value = "", std::string type = "", std::function<void(uint64_t, uint64_t)> onProgress = nullptr);
        Result Post(std::string url, Headers headers, std::string value = "", std::string type = "", std::function<void(uint64_t, uint64_t)> onProgress = nullptr);
        Result Post(std::string url, Headers headers, UploadFormDataItems items, std::function<void(uint64_t, uint64_t)> onProgress = nullptr);
        Result Put(std::string url, Headers headers, std::string value, std::string type);
        Result Delete(std::string url, Headers headers);
        Result Get(std::string url, Headers headers = Headers(), DownloadProgress progress = nullptr);
        Result Get(std::string url, Headers headers, ResponseHandler rh,
           ContentReceiver cr, DownloadProgress progress = nullptr);

        void set_follow_location(bool) {
            return;
        }
    };

    namespace ws {
        enum CloseStatus {
            GoingAway
        };

        class WebSocketClient {
        public:
            WebSocketClient(std::string url, Headers headers) {}

            bool connect();
            void send(std::string msg);
            void set_websocket_ping_interval(float num);
            void close(CloseStatus stat, std::string msg);
            bool read(std::string& msg);
        };
    }
}