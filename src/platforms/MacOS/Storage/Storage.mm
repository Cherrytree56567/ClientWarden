#include "storage.h"

#import <Cocoa/Cocoa.h>

namespace clientwarden::platforms {
    Storage::Storage() {
        NSBundle* bundle = [NSBundle mainBundle];

        if ([bundle bundleIdentifier] != nil) {
            NSString* appPath = [[NSBundle mainBundle] bundlePath];
            std::string appDir([appPath UTF8String]);
            m_path = std::filesystem::path(appDir);
        } else {
            NSString* appPath = [[NSBundle mainBundle] executablePath];
            std::string appDir([appPath UTF8String]);
            m_path = std::filesystem::path(appDir).parent_path();
        }

        m_path.append("Contents");
        m_path.append("Resources");
    }

    Storage::Storage(ItemId id) {
        /*
        * https://stackoverflow.com/questions/8430777/programmatically-get-path-to-application-support-folder
        */
        NSArray* paths = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
        NSString* applicationSupportDirectory = [paths firstObject];

        std::string as_dir([applicationSupportDirectory UTF8String]);

        m_path = std::filesystem::path(as_dir);
        m_path.append("ClientWarden");
        m_path.append(id);

        /*
        * Create a Dir
        * https://en.cppreference.com/w/cpp/filesystem/create_directory.html
        */
        try {
            std::filesystem::create_directories(m_path);
        } catch (...) {
            spdlog::error("Failed to create cw path");
        }
    }

    Storage::Storage(std::filesystem::path path) {
        m_path = path;

        /*
        * Create a Dir
        * https://en.cppreference.com/w/cpp/filesystem/create_directory.html
        */
        try {
            std::filesystem::create_directories(m_path);
        } catch (...) {
            
        }
    }

    /**
     * @brief Reads a file and updates progress with the provided callback
     * @param file File Path
     * @param on_progress Callback for updating progress
     * @param size How much of the percentage it should update (eg: 0.5f would mean that it would
     *  report 50% when its completed).
     */
    std::expected<std::string, StorageError> Storage::read(std::filesystem::path file, 
        std::function<void(float)> on_progress, float size) {
        try {
            std::filesystem::path file_path = file.is_absolute() ? file : (m_path / file);

            if (!std::filesystem::exists(file_path)) {
                return std::unexpected(StorageError::NotFound);
            }

            std::ifstream file_stream(file_path, std::ios::in | std::ios::binary);

            if (!file_stream) {
                return std::unexpected(StorageError::Unknown);
            }

            std::error_code error_code;
            const uintmax_t total = std::filesystem::file_size(file_path, error_code);

            if (error_code) {
                return std::unexpected(StorageError::Unknown);
            }

            constexpr std::size_t chunk_size = 64 * 1024;
            std::string data(static_cast<std::size_t>(total), '\0');
            std::size_t done = 0;

            while (done < data.size()) {
                const size_t count = std::min(chunk_size, data.size() - done);
                if (!file_stream.read(data.data() + done, static_cast<std::streamsize>(count))) {
                    return std::unexpected(StorageError::Unknown);
                }

                done += count;

                if (on_progress) {
                    on_progress(size * static_cast<float>(done) / static_cast<float>(data.size()));
                }
            }

            if (data.empty() && on_progress) {
                on_progress(size);
            }

            return std::move(data);
        } catch (...) {
            return std::unexpected(StorageError::Unknown);
        }
    }

    std::expected<std::vector<uint8_t>, StorageError> Storage::readBinary(
        std::filesystem::path file, std::function<void(float)> on_progress, float size) {
        try {
            std::filesystem::path file_path = file.is_absolute() ? file : (m_path / file);

            if (!std::filesystem::exists(file_path)) {
                return std::unexpected(StorageError::NotFound);
            }

            std::ifstream file_stream(file_path, std::ios::in | std::ios::binary);

            if (!file_stream) {
                return std::unexpected(StorageError::Unknown);
            }

            std::error_code error_code;
            const uintmax_t total = std::filesystem::file_size(file_path, error_code);

            if (error_code) {
                return std::unexpected(StorageError::Unknown);
            }

            constexpr std::size_t chunk_size = 64 * 1024;
            std::vector<uint8_t> data(static_cast<std::size_t>(total));
            std::size_t done = 0;

            while (done < data.size()) {
                const size_t count = std::min(chunk_size, data.size() - done);
                if (!file_stream.read(reinterpret_cast<char*>(data.data() + done), 
                    static_cast<std::streamsize>(count))) {
                    return std::unexpected(StorageError::Unknown);
                }

                done += count;

                if (on_progress) {
                    on_progress(size * static_cast<float>(done) / static_cast<float>(data.size()));
                }
            }

            if (data.empty() && on_progress) {
                on_progress(size);
            }

            return std::move(data);
        } catch (...) {
            return std::unexpected(StorageError::Unknown);
        }
    }

    std::expected<Botan::secure_vector<uint8_t>, StorageError> Storage::readSecure(
        std::filesystem::path file, std::function<void(float)> on_progress, float size) {
        try {
            std::filesystem::path file_path = file.is_absolute() ? file : (m_path / file);

            if (!std::filesystem::exists(file_path)) {
                return std::unexpected(StorageError::NotFound);
            }

            std::ifstream file_stream(file_path, std::ios::in | std::ios::binary);

            if (!file_stream) {
                return std::unexpected(StorageError::Unknown);
            }

            std::error_code error_code;
            const uintmax_t total = std::filesystem::file_size(file_path, error_code);

            if (error_code) {
                return std::unexpected(StorageError::Unknown);
            }

            constexpr std::size_t chunk_size = 64 * 1024;
            Botan::secure_vector<uint8_t> data(static_cast<std::size_t>(total));
            std::size_t done = 0;

            while (done < data.size()) {
                const size_t count = std::min(chunk_size, data.size() - done);
                if (!file_stream.read(reinterpret_cast<char*>(data.data() + done), 
                    static_cast<std::streamsize>(count))) {
                    return std::unexpected(StorageError::Unknown);
                }

                done += count;

                if (on_progress) {
                    on_progress(size * static_cast<float>(done) / static_cast<float>(data.size()));
                }
            }

            if (data.empty() && on_progress) {
                on_progress(size);
            }

            return std::move(data);
        } catch (...) {
            return std::unexpected(StorageError::Unknown);
        }
    }

    StorageError Storage::write(std::filesystem::path file, std::string data) {
        std::filesystem::path file_path = file.is_absolute() ? file : (m_path / file);
        std::filesystem::create_directories(file_path.parent_path());

        std::ofstream file_stream(file_path, std::ios::binary);
        if (!file_stream) {
            return StorageError::Unknown;
        }

        file_stream.write(data.data(), data.size());

        if (!file_stream) {
            return StorageError::Unknown;
        }

        return StorageError::Success;
    }

    StorageError Storage::write(std::filesystem::path file, Botan::secure_vector<uint8_t> data) {
        std::filesystem::path file_path = file.is_absolute() ? file : (m_path / file);
        std::filesystem::create_directories(file_path.parent_path());

        std::ofstream file_stream(file_path, std::ios::binary);
        if (!file_stream) {
            return StorageError::Unknown;
        }

        file_stream.write(reinterpret_cast<const char*>(data.data()), data.size());

        if (!file_stream) {
            return StorageError::Unknown;
        }

        return StorageError::Success;
    }

    StorageError Storage::remove(std::filesystem::path file) {
        std::filesystem::path file_path = file.is_absolute() ? file : (m_path / file);
        if (!std::filesystem::exists(file_path)) {
            return StorageError::NotFound;
        }

        if (!std::filesystem::remove(file_path)) {
            return StorageError::Unknown;
        }

        return StorageError::Success;
    }

    StorageError Storage::rename(std::filesystem::path file, std::string name) {
        std::filesystem::path file_path = file.is_absolute() ? file : (m_path / file);
        if (!std::filesystem::exists(file_path)) {
            return StorageError::NotFound;
        }

        std::filesystem::path new_path = file_path.parent_path() / name;

        std::filesystem::rename(file_path, new_path);

        return StorageError::Success;
    }

    std::expected<bool, StorageError> Storage::exists(std::filesystem::path file) {
        std::filesystem::path file_path = file.is_absolute() ? file : (m_path / file);
        return std::filesystem::exists(file_path);
    }

    std::filesystem::path Storage::getPath() {
        return m_path;
    }
}