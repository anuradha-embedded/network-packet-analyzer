#ifndef NPA_BYTE_READER_HPP
#define NPA_BYTE_READER_HPP

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace npa {

// A bounds-checked cursor over a contiguous byte buffer. All multi-byte reads
// are explicit about endianness so callers never depend on host byte order.
// The reader owns no memory; the caller guarantees the underlying buffer
// outlives the reader.
class ByteReader {
public:
    ByteReader(const std::uint8_t* data, std::size_t size) noexcept
        : data_(data), size_(size), pos_(0) {}

    explicit ByteReader(const std::vector<std::uint8_t>& buf) noexcept
        : data_(buf.data()), size_(buf.size()), pos_(0) {}

    std::size_t position() const noexcept { return pos_; }
    std::size_t size() const noexcept { return size_; }
    std::size_t remaining() const noexcept { return size_ - pos_; }
    bool exhausted() const noexcept { return pos_ >= size_; }

    void seek(std::size_t pos) {
        if (pos > size_) {
            throw std::out_of_range("ByteReader::seek past end of buffer");
        }
        pos_ = pos;
    }

    void skip(std::size_t count) {
        ensure(count);
        pos_ += count;
    }

    std::uint8_t u8() {
        ensure(1);
        return data_[pos_++];
    }

    std::uint16_t u16_be() {
        ensure(2);
        std::uint16_t v = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(data_[pos_]) << 8) |
            static_cast<std::uint16_t>(data_[pos_ + 1]));
        pos_ += 2;
        return v;
    }

    std::uint16_t u16_le() {
        ensure(2);
        std::uint16_t v = static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(data_[pos_]) |
            (static_cast<std::uint16_t>(data_[pos_ + 1]) << 8));
        pos_ += 2;
        return v;
    }

    std::uint32_t u32_be() {
        ensure(4);
        std::uint32_t v =
            (static_cast<std::uint32_t>(data_[pos_]) << 24) |
            (static_cast<std::uint32_t>(data_[pos_ + 1]) << 16) |
            (static_cast<std::uint32_t>(data_[pos_ + 2]) << 8) |
            static_cast<std::uint32_t>(data_[pos_ + 3]);
        pos_ += 4;
        return v;
    }

    std::uint32_t u32_le() {
        ensure(4);
        std::uint32_t v =
            static_cast<std::uint32_t>(data_[pos_]) |
            (static_cast<std::uint32_t>(data_[pos_ + 1]) << 8) |
            (static_cast<std::uint32_t>(data_[pos_ + 2]) << 16) |
            (static_cast<std::uint32_t>(data_[pos_ + 3]) << 24);
        pos_ += 4;
        return v;
    }

    // Returns a pointer to `count` bytes at the cursor and advances past them.
    const std::uint8_t* bytes(std::size_t count) {
        ensure(count);
        const std::uint8_t* p = data_ + pos_;
        pos_ += count;
        return p;
    }

private:
    void ensure(std::size_t count) const {
        if (pos_ + count > size_) {
            throw std::out_of_range("ByteReader: read past end of buffer");
        }
    }

    const std::uint8_t* data_;
    std::size_t size_;
    std::size_t pos_;
};

}  // namespace npa

#endif  // NPA_BYTE_READER_HPP
