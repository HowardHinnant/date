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

// parse finds from_stream overloads that are not declared in date.h:
// those for utc_time, tai_time and gps_time in tz.h, and those of user types.

#include "tz.h"
#include <cassert>
#include <istream>
#include <sstream>
#include <string>

namespace user
{

struct day_of_year
{
    int value;
};

template <class CharT, class Traits>
std::basic_istream<CharT, Traits>&
from_stream(std::basic_istream<CharT, Traits>& is, const CharT* fmt, day_of_year& d,
            std::basic_string<CharT, Traits>* abbrev = nullptr,
            std::chrono::minutes* offset = nullptr)
{
    date::days n;
    if (date::from_stream(is, fmt, n, abbrev, offset))
        d.value = static_cast<int>(n.count());
    return is;
}

}  // namespace user

template <class Clock>
void
test(const std::string& zone)
{
    using namespace date;
    using namespace std::chrono;
    using time_point = std::chrono::time_point<Clock, milliseconds>;

    auto const expected = time_point{clock_cast<Clock>(sys_days{2021_y/March/9}) +
                                     hours{1} + milliseconds{2345}};
    auto const in = format("%F %T", expected) + ' ' + zone + " +0200";
    std::string const fmt = "%F %T %Z %z";
    std::string abbrev;
    minutes offset{};
    {
        time_point tp;
        std::istringstream is{in};
        is >> parse("%F %T", tp);
        assert(!is.fail());
        assert(tp == expected);
    }
    {
        time_point tp;
        std::wistringstream is{std::wstring(in.begin(), in.end())};
        is >> parse(L"%F %T", tp);
        assert(!is.fail());
        assert(tp == expected);
    }
    // All combinations of the other arguments
    for (int i = 0; i < 6; ++i)
    {
        time_point tp;
        std::istringstream is{in};
        switch (i)
        {
        case 0: is >> parse(fmt, tp, abbrev); break;
        case 1: is >> parse(fmt, tp, offset); break;
        case 2: is >> parse(fmt, tp, abbrev, offset); break;
        case 3: is >> parse(fmt.c_str(), tp, abbrev); break;
        case 4: is >> parse(fmt.c_str(), tp, offset); break;
        case 5: is >> parse(fmt.c_str(), tp, abbrev, offset); break;
        }
        assert(!is.fail());
    }
    assert(abbrev == zone);
    assert(offset == hours{2});
    {
        time_point tp;
        std::istringstream is{"2021-02-29 00:00:00"};
        is >> parse("%F %T", tp);
        assert(is.fail());
    }
}

int
main()
{
    using namespace date;

    test<utc_clock>("UTC");
    test<tai_clock>("TAI");
    test<gps_clock>("GPS");

    user::day_of_year d{};
    std::istringstream is{"068"};
    is >> parse("%j", d);
    assert(!is.fail());
    assert(d.value == 68);
}
