// The MIT License (MIT)
//
// Copyright (c) 2016 Howard Hinnant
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

#include "date.h"
#include <cassert>
#include <chrono>
#include <sstream>

template <class T>
void
test(const std::string& in_fmt, const std::string& input,
     const std::string& out_fmt, const std::string& output)
{
    std::istringstream in{input};
    T t;
    in >> parse(in_fmt, t);
    assert(!in.fail());
    auto s = date::format(out_fmt, t);
    assert(s == output);
}

int
main()
{
    using namespace date;
    test<year>("%Y", "2017", "%Y", "2017");
    test<month>("%m", "3", "%m", "03");
    test<day>("%d", "25", "%d", "25");
    test<year_month>("%Y-%m", "2017-03", "%Y-%m", "2017-03");
    test<year_month>("%y%m", "1703", "%Y-%m", "2017-03");
    test<month_day>("%m/%d", "3/25", "%m/%d", "03/25");
    test<weekday>("%w", "3", "%w", "3");

    // A zero width leaves no room for a sign or any digits, so a signed
    // field such as %0Y must fail instead of consuming the sign and then
    // reading an unbounded number of digits.
    for (auto input : {"-2017-03-25", "+2017-03-25", "2017-03-25"})
    {
        std::istringstream in{input};
        year_month_day ymd;
        in >> parse("%0Y-%m-%d", ymd);
        assert(in.fail());
    }

    // Fractional seconds just below 10 are rounded up to two digits, not three.
    {
        using std::chrono::duration;
        duration<double> d{9.9999999};
        assert(date::format("%S", d) == "10.000000");
        assert(date::format("%T", d) == "00:00:10.000000");
        assert(date::format("%T", -d) == "-00:00:10.000000");
        assert(date::format("%F %T", sys_time<duration<double>>{d}) ==
               "1970-01-01 00:00:10.000000");

        std::istringstream in{date::format("%T", d)};
        duration<double> result;
        in >> date::parse("%T", result);
        assert(!in.fail());
        assert(result == std::chrono::seconds{10});
    }

    // Splitting this into fields leaves a tiny negative number of seconds.
    {
        std::ostringstream out;
        out << make_time(std::chrono::duration<double, std::ratio<3600>>{61./60});
        assert(out.str() == "01:01:00.000000");
    }
}
