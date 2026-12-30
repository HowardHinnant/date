// The MIT License (MIT)
//
// Copyright (c) 2017 Howard Hinnant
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

// template <class Duration>
// class decimal_format_seconds
// {
//     using CT = typename std::common_type<Duration, std::chrono::seconds>::type;
//     using rep = typename CT::rep;
// public:
//     static unsigned constexpr width = detail::width<CT::period::den>::value < 19 ?
//                                       detail::width<CT::period::den>::value : 6u;
//     using precision = std::chrono::duration<rep,
//                                             std::ratio<1, static_pow10<width>::value>>;
// private:
//     std::chrono::seconds s_;
//     precision            sub_s_;
//
// public:
//     constexpr explicit decimal_format_seconds(const Duration& d) noexcept;
//
//     constexpr std::chrono::seconds& seconds() noexcept;
//     constexpr std::chrono::seconds seconds() const noexcept;
//     constexpr precision subseconds() const noexcept;
//     constexpr precision to_duration() const noexcept;
//
//     template <class CharT, class Traits>
//     friend
//     std::basic_ostream<CharT, Traits>&
//     operator<<(std::basic_ostream<CharT, Traits>& os, const decimal_format_seconds& x);
// };

#include "date.h"

#include <cassert>
#include <iomanip>
#include <sstream>
#include <string>
#include <type_traits>

using fortnights = std::chrono::duration<date::weeks::rep,
                                         date::detail::ratio_multiply<std::ratio<2>,
                                                                      date::weeks::period>>;

using microfortnights = std::chrono::duration<std::int64_t,
                                              date::detail::ratio_multiply<fortnights::period,
                                                                           std::micro>>;

int
main()
{
    using namespace date::detail;
    using namespace std;
    using namespace std::chrono;

    {
        using D = decimal_format_seconds<minutes>;
        static_assert(is_same<D::precision, seconds>{}, "");
        static_assert(D::width == 0, "");
        D dfs{minutes{3}};
        assert(dfs.seconds() == seconds{180});
        assert(dfs.to_duration() == seconds{180});
        ostringstream out;
        out << dfs;
        assert(out.str() == "180");
    }
    {
        using D = decimal_format_seconds<seconds>;
        static_assert(is_same<D::precision, seconds>{}, "");
        static_assert(D::width == 0, "");
        D dfs{seconds{3}};
        assert(dfs.seconds() == seconds{3});
        assert(dfs.to_duration() == seconds{3});
        ostringstream out;
        out << dfs;
        assert(out.str() == "03");
    }
    {
        using D = decimal_format_seconds<milliseconds>;
        static_assert(D::width == 3, "");
        D dfs{seconds{3}};
        assert(dfs.seconds() == seconds{3});
        assert(dfs.to_duration() == seconds{3});
        assert(dfs.subseconds() == milliseconds{0});
        ostringstream out;
        out << dfs;
        assert(out.str() == "03.000");
    }
    {
        using D = decimal_format_seconds<milliseconds>;
        static_assert(D::width == 3, "");
        D dfs{milliseconds{3}};
        assert(dfs.seconds() == seconds{0});
        assert(dfs.to_duration() == milliseconds{3});
        assert(dfs.subseconds() == milliseconds{3});
        ostringstream out;
        out << dfs;
        assert(out.str() == "00.003");
    }
    {
        using D = decimal_format_seconds<microfortnights>;
        static_assert(D::width == 4, "");
        D dfs{microfortnights{3}};
        using S = D::precision;
        assert(dfs.seconds() == seconds{3});
        assert(dfs.to_duration() == S{36288});
        assert(dfs.subseconds() == S{6288});
        ostringstream out;
        out << dfs;
        assert(out.str() == "03.6288");
    }
    {
        using CT = common_type<seconds, microfortnights>::type;
        using D = decimal_format_seconds<CT>;
        static_assert(D::width == 4, "");
        D dfs{microfortnights{3}};
        using S = D::precision;
        assert(dfs.seconds() == seconds{3});
        assert(dfs.to_duration() == S{36288});
        assert(dfs.subseconds() == S{6288});
        ostringstream out;
        out << dfs;
        assert(out.str() == "03.6288");
    }
    {
        using D = decimal_format_seconds<duration<double>>;
        static_assert(D::width == 0, "");
        static_assert(D::fractional_digits == 6, "");
        const struct {double s; const char* str;} tests[] =
        {
            {0., "00.000000"},
            {5.25, "05.250000"},
            {9.999999, "09.999999"},
            {9.9999999, "10.000000"},  // rounds up to 10
            {10., "10.000000"},
            {42.5, "42.500000"}
        };
        for (auto const& t : tests)
        {
            ostringstream out;
            out << D{duration<double>{t.s}};
            assert(out.str() == t.str);
            wostringstream wout;
            wout << D{duration<double>{t.s}};
            assert(wout.str() == wstring(t.str, t.str + 9));
        }
        // The format of the stream is not used, and it is restored.
        ostringstream out;
        out << left << showpos << setfill('*') << setprecision(2);
        out << D{duration<double>{5.25}} << ' ' << setw(8) << 1.125;
        assert(out.str() == "05.250000 +1.1****");
    }
    {
        using D = decimal_format_seconds<duration<double, milli>>;
        static_assert(D::fractional_digits == 9, "");
        ostringstream out;
        out << D{duration<double, milli>{1500}} << ' '
            << D{duration<double, milli>{9999.9999999}};
        assert(out.str() == "01.500000000 10.000000000");
    }
}
