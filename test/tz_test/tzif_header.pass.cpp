// The MIT License (MIT)
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

// Zoneinfo files with a malformed header must be rejected with a runtime_error,
// whether or not NDEBUG is defined.

#include "tz.h"
#include "tz_private.h"

#if USE_OS_TZDB

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <unistd.h>

std::string
big_endian(std::int32_t i)
{
    auto u = static_cast<std::uint32_t>(i);
    std::string s;
    for (int shift = 24; shift >= 0; shift -= 8)
        s += static_cast<char>((u >> shift) & 0xff);
    return s;
}

std::string
header(char version, std::int32_t leapcnt, std::int32_t timecnt, std::int32_t typecnt,
       std::int32_t charcnt)
{
    return "TZif" + std::string(1, version) + std::string(15, '\0') +
           big_endian(0) + big_endian(0) + big_endian(leapcnt) +
           big_endian(timecnt) + big_endian(typecnt) + big_endian(charcnt);
}

// Writes contents to path and loads it as a time zone.  Returns the abbreviation in
// effect, or the error message.
std::string
load(const std::string& path, const std::string& contents)
{
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << contents;
    }
    // Names are relative to the zoneinfo directory.  Extra ..'s stay at the root.
    std::string name;
    for (int i = 0; i < 32; ++i)
        name += "../";
    date::time_zone tz{name + path, date::detail::undocumented{}};
    try
    {
        return tz.get_info(date::sys_days{date::year{2020}/1/1}).abbrev;
    }
    catch (const std::runtime_error& e)
    {
        return e.what();
    }
}

int
main()
{
    char path[] = "/tmp/tzif_header_XXXXXX";
    int fd = mkstemp(path);
    if (fd == -1)
        return 1;
    close(fd);

    int failures = 0;
    auto check = [&](const std::string& contents, const std::string& expected)
    {
        auto result = load(path, contents);
        if (result.find(expected) == std::string::npos)
        {
            std::cerr << "expected \"" << expected << "\", got \"" << result << "\"\n";
            ++failures;
        }
    };

    // One local time type: UTC
    const std::string data = std::string(6, '\0') + std::string("UTC\0", 4);
    const std::string v1 = header('\0', 0, 0, 1, 4) + data;
    const std::string v2 = header('2', 0, 0, 1, 4) + data;
    const std::string footer = "\nUTC0\n";
    const std::int32_t big = 0x7fffffff;

    check(v1, "UTC");
    check(v2 + v2 + footer, "UTC");
    check(header('2', 0, 0, 0, 0) + v2 + footer, "UTC");

    check("", "truncated header");
    check(v1.substr(0, 43), "truncated header");
    check(v2, "truncated header");
    check(v2 + v2.substr(0, 43), "truncated header");

    check("TZxx" + v1.substr(4), "does not start with TZif");
    check(v2 + "TZxx" + v2.substr(4) + footer, "does not start with TZif");

    check(v2 + header('3', 0, 0, 1, 4) + data + footer, "different versions");

    check(header('\0', -1, 0, 1, 4) + data, "negative count");
    check(header('\0', 0, -1, 1, 4) + data, "negative count");
    check(header('\0', 0, 0, -1, 4) + data, "negative count");
    check(header('\0', 0, 0, 1, -1) + data, "negative count");
    check(header('2', 0, -1, 1, 4) + data + v2 + footer, "negative count");
    check(v2 + header('2', 0, -1, 1, 4) + data + footer, "negative count");

    check(v1.substr(0, v1.size() - 1), "truncated data");
    check(header('\0', 0, big, 1, 4) + data, "truncated data");
    check(header('2', big, big, big, big) + data + v2 + footer, "truncated data");
    check(v2 + header('2', 0, big, 1, 4) + data + footer, "truncated data");
    // This size wraps around to the actual one in 32 bits
    check(header('2', 0x20000000, 0, 1, 4) + data + v2 + footer, "truncated data");

    std::remove(path);
    return failures != 0;
}

#else  // !USE_OS_TZDB

int
main()
{
}

#endif  // !USE_OS_TZDB
