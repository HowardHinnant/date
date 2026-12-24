// The MIT License (MIT)
//
// Copyright (c) 2016 Howard Hinnant
// Copyright (c) 2026 fhgffy
// Copyright (c) 2026 wissaaamm
// Copyright (c) 2026 Mike McClintock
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

// This test is meant to maintain a record of the sizeof each type.

#include "date.h"
#include <cassert>
#include <chrono>
#include <sstream>
#include <string>

void
test_a()
{
    using namespace date;
    {
        // correct abbreviation
        std::istringstream in{"Sun 2016-12-11"};
        sys_days tp;
        in >> parse("%a %F", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // correct abbreviation
        std::istringstream in{"Sun 2016-12-11"};
        sys_days tp;
        in >> parse("%A %F", tp);
        // this may fail with libstdc++, see https://github.com/HowardHinnant/date/issues/388
        // possible workaround: compile date.h with -DONLY_C_LOCALE=1
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // correct full name
        std::istringstream in{"Sunday 2016-12-11"};
        sys_days tp;
        in >> parse("%a %F", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // correct full name
        std::istringstream in{"Sunday 2016-12-11"};
        sys_days tp;
        in >> parse("%A %F", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // not a valid name
        std::istringstream in{"Dec 2016-12-11"};
        sys_days tp;
        in >> parse("%a %F", tp);
        assert( in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 1970_y/1/1);
    }
    {
        // wrong name
        std::istringstream in{"Sat 2016-12-11"};
        sys_days tp;
        in >> parse("%a %F", tp);
        assert( in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 1970_y/1/1);
    }
    {
        // extra ws in input
        std::istringstream in{"Sun  2016-12-11"};
        sys_days tp;
        in >> parse("%a %F", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // extra ws in format
        std::istringstream in{"Sun 2016-12-11"};
        sys_days tp;
        in >> parse("%a  %F", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
}

void
test_b()
{
    using namespace date;
    {
        // correct abbreviation
        std::istringstream in{"Dec 11 2016"};
        sys_days tp;
        in >> parse("%b %d %Y", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // correct abbreviation
        std::istringstream in{"Dec 11 2016"};
        sys_days tp;
        in >> parse("%B %d %Y", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // correct abbreviation
        std::istringstream in{"Dec 11 2016"};
        sys_days tp;
        in >> parse("%h %d %Y", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // correct full name
        std::istringstream in{"December 11 2016"};
        sys_days tp;
        in >> parse("%b %d %Y", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // correct full name
        std::istringstream in{"December 11 2016"};
        sys_days tp;
        in >> parse("%B %d %Y", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // correct full name
        std::istringstream in{"December 11 2016"};
        sys_days tp;
        in >> parse("%h %d %Y", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 2016_y/12/11);
    }
    {
        // incorrect abbreviation
        std::istringstream in{"Dece 11 2016"};
        sys_days tp;
        in >> parse("%b %d %Y", tp);
        assert( in.fail());
        assert(!in.bad());
        assert(!in.eof());
        assert(tp == 1970_y/1/1);
    }
}

void
test_c()
{
    using namespace date;
    using namespace std::chrono;
    {
        // correct abbreviation
        std::istringstream in{"Sun Dec 11 14:02:43 2016"};
        sys_seconds tp;
        in >> parse("%c", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + hours{14} + minutes{2} + seconds{43});
    }
    {
        // can't parse negative years with "%c" directly
        std::istringstream in{"Sun Dec 11 14:02:43 -2016"};
        sys_seconds tp;
        in >> parse("%c", tp);
        assert(in.fail());
    }
}

void
test_x()
{
    using namespace date;
    using namespace std::chrono;
    {
        // correct abbreviation
        std::istringstream in{"12/11/16"};
        sys_seconds tp;
        in >> parse("%x", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11});
    }
}

void
test_X()
{
    using namespace date;
    using namespace std::chrono;
    {
        // correct abbreviation
        std::istringstream in{"2016-12-11 14:02:43"};
        sys_seconds tp;
        in >> parse("%F %X", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + hours{14} + minutes{2} + seconds{43});
    }
}

void
test_C()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"20 16 12 11"};
        sys_days tp;
        in >> parse("%C %y %m %d", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 2016_y/12/11);
    }
    {
        std::istringstream in{"-2 1 12 11"};
        sys_days tp;
        in >> parse("%C %y %m %d", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == -101_y/12/11);
    }
    {
        std::istringstream in{"-1 0 12 11"};
        sys_days tp;
        in >> parse("%C %y %m %d", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == -100_y/12/11);
    }
    {
        std::istringstream in{"-1 99 12 11"};
        sys_days tp;
        in >> parse("%C %y %m %d", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == -99_y/12/11);
    }
    {
        std::istringstream in{"-1 1 12 11"};
        sys_days tp;
        in >> parse("%C %y %m %d", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == -1_y/12/11);
    }
    {
        std::istringstream in{"0 0 12 11"};
        sys_days tp;
        in >> parse("%C %y %m %d", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 0_y/12/11);
    }
    {
        std::istringstream in{"0 1 12 11"};
        sys_days tp;
        in >> parse("%C %y %m %d", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 1_y/12/11);
    }
    {
        std::istringstream in{"0 99 12 11"};
        sys_days tp;
        in >> parse("%C %y %m %d", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 99_y/12/11);
    }
    {
        std::istringstream in{"1 0 12 11"};
        sys_days tp;
        in >> parse("%C %y %m %d", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 100_y/12/11);
    }
    {
        std::istringstream in{"1 1 12 11"};
        sys_days tp;
        in >> parse("%C %y %m %d", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 101_y/12/11);
    }
}

void
test_d()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"2016 09 12"};
        sys_days tp;
        in >> parse("%Y %d %m", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 2016_y/12/9);
    }
    {
        std::istringstream in{"2016 09 12"};
        sys_days tp;
        in >> parse("%Y %e %m", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 2016_y/12/9);
    }
    {
        std::istringstream in{"2016 9 12"};
        sys_days tp;
        in >> parse("%Y %d %m", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 2016_y/12/9);
    }
    {
        std::istringstream in{"2016 9 12"};
        sys_days tp;
        in >> parse("%Y %e %m", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 2016_y/12/9);
    }
    {
        std::istringstream in{"2016 +9 12"};
        sys_days tp;
        in >> parse("%Y %d %m", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016 +9 12"};
        sys_days tp;
        in >> parse("%Y %e %m", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016 -9 12"};
        sys_days tp;
        in >> parse("%Y %d %m", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016 -9 12"};
        sys_days tp;
        in >> parse("%Y %e %m", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016 31 11"};
        sys_days tp;
        in >> parse("%Y %e %m", tp);
        assert(in.fail());
    }
}

void
test_D()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"12/11/16"};
        sys_days tp;
        in >> parse("%D", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 2016_y/12/11);
    }
}

void
test_F()
{
    using namespace date;
    using namespace std::chrono;
    using date::year_month_day;
    {
        std::istringstream in{"2016-12-13"};
        sys_days tp;
        in >> parse("%F", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 2016_y/12/13);
    }
    {
        std::istringstream in{"2016-12-13"};
        year_month_day tp{};
        in >> parse("%F", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 2016_y/12/13);
    }
}

void
test_H()
{
    using namespace date;
    using namespace std::chrono;
    using date::sys_time;
    {
        std::istringstream in{"2016-12-11 15"};
        sys_time<hours> tp;
        in >> parse("%F %H", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + hours{15});
    }
    {
        std::istringstream in{"2016-12-11 24"};
        sys_time<hours> tp;
        in >> parse("%F %H", tp);
        assert(in.fail());
    }
}

void
test_HI()
{
    using namespace date;
    using namespace std::chrono;
    // The 24-hour field disambiguates the 12-hour field without %p.
    for (int h = 0; h < 24; ++h)
    {
        for (int i = 1; i <= 12; ++i)
        {
            const bool consistent = i == (h % 12 == 0 ? 12 : h % 12);
            for (bool reversed : {false, true})
            {
                std::ostringstream text;
                text << (reversed ? i : h) << ' ' << (reversed ? h : i);
                std::istringstream in{text.str()};
                hours value{99};
                in >> parse(reversed ? "%I %H" : "%H %I", value);
                assert(in.fail() == !consistent);
                assert(value == (consistent ? hours{h} : hours{99}));
            }
        }
    }
    {
        std::istringstream in{"2026-10-03 13 01"};
        sys_seconds value{};
        in >> parse("%F %H %I", value);
        assert(!in.fail());
        assert(value == sys_days{2026_y/October/3} + hours{13});
    }
    {
        std::wistringstream in{L"23 11"};
        hours value{99};
        from_stream(in, L"%H %I", value);
        assert(!in.fail());
        assert(value == hours{23});
    }
}

void
test_Ip()
{
    using namespace date;
    using namespace std::chrono;
    using date::sys_time;
    {
        std::istringstream in{"2016-12-11 1 pm"};
        sys_time<hours> tp;
        in >> parse("%F %I %p", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + hours{13});
    }
    {
        std::istringstream in{"2016-12-11 1 am"};
        sys_time<hours> tp;
        in >> parse("%F %I %p", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + hours{1});
    }
    {
        std::istringstream in{"2016-12-11 13 am"};
        sys_time<hours> tp;
        in >> parse("%F %I %p", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-11 +1 pm"};
        sys_time<hours> tp;
        in >> parse("%F %I %p", tp);
        assert(in.fail());
    }
}

void
test_j()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"2016 361"};
        sys_days tp;
        in >> parse("%Y %j", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26});
    }
    {
        std::istringstream in{"2016 366"};
        sys_days tp;
        in >> parse("%Y %j", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/31});
    }
    {
        std::istringstream in{"2016 000"};
        sys_days tp;
        in >> parse("%Y %j", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2015 366"};
        sys_days tp;
        in >> parse("%Y %j", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016 400"};
        sys_days tp;
        in >> parse("%Y %j", tp);
        assert(in.fail());
    }
}

void
test_m()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"2016 12 09"};
        sys_days tp;
        in >> parse("%Y %d %m", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 2016_y/9/12);
    }
    {
        std::istringstream in{"2016 12 9"};
        sys_days tp;
        in >> parse("%Y %d %m", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == 2016_y/9/12);
    }
    {
        std::istringstream in{"2016 12 13"};
        sys_days tp;
        in >> parse("%Y %d %m", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-+3"};
        sys_days tp;
        in >> parse("%Y-%d-%m", tp);
        assert(in.fail());
    }
}

void
test_M()
{
    using namespace date;
    using namespace std::chrono;
    using date::sys_time;
    {
        std::istringstream in{"2016-12-11 15"};
        sys_time<minutes> tp;
        in >> parse("%F %M", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + minutes{15});
    }
    {
        std::istringstream in{"2016-12-11 65"};
        sys_time<minutes> tp;
        in >> parse("%F %M", tp);
        assert(in.fail());
    }
}

void
test_S()
{
    using namespace date;
    using namespace std::chrono;
    using date::sys_time;
    {
        std::istringstream in{"2016-12-11 15"};
        sys_seconds tp;
        in >> parse("%F %S", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + seconds{15});
    }
    {
        std::istringstream in{"2016-12-11 15.001"};
        sys_time<milliseconds> tp;
        in >> parse("%F %S", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + seconds{15} + milliseconds{1});
    }
    {
        std::istringstream in{"2016-12-11 60"};
        sys_seconds tp;
        in >> parse("%F %S", tp);
        assert(in.fail());
    }
}

void
test_T()
{
    using namespace date;
    using namespace std::chrono;
    using date::sys_time;
    {
        std::istringstream in{"2016-12-11 15:43:22"};
        sys_seconds tp;
        in >> parse("%F %T", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + hours{15} + minutes{43} + seconds{22});
    }
    {
        std::istringstream in{"2016-12-11 15:43:22.001"};
        sys_time<milliseconds> tp;
        in >> parse("%F %T", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + hours{15} + minutes{43} + seconds{22} +
                                              milliseconds{1});
    }
    {
        std::istringstream in{"2016-12-11 15:43:22"};
        sys_time<milliseconds> tp;
        in >> parse("%F %T", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + hours{15} + minutes{43} + seconds{22});
    }
    {
        std::istringstream in{"15:43:22.001"};
        milliseconds d;
        in >> parse("%T", d);
        assert(!in.fail());
        assert(!in.bad());
        assert(d == hours{15} + minutes{43} + seconds{22} + milliseconds{1});
    }
    {
        std::istringstream in{"2016-12-11 24:43:22"};
        sys_seconds tp;
        in >> parse("%F %T", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-11 15:60:22"};
        sys_seconds tp;
        in >> parse("%F %T", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-11 15:43:60"};
        sys_seconds tp;
        in >> parse("%F %T", tp);
        assert(in.fail());
    }
}

void
test_p()
{
    using namespace date;
    using namespace std::chrono;
    using date::sys_time;
    // A 24-hour time must agree with a separately parsed AM/PM marker.
    {
        std::istringstream in{"2016-12-11 01:30 PM"};
        sys_seconds tp{};
        in >> parse("%F %R %p", tp);
        assert(in.fail());
        assert(tp == sys_seconds{});
    }
    {
        std::istringstream in{"AM 12"};
        hours h{99};
        in >> parse("%p %H", h);
        assert(in.fail());
        assert(h == hours{99});
    }
    {
        std::istringstream in{"12 PM 00 AM"};
        hours h{};
        in >> parse("%H %p", h);
        assert(!in.fail() && h == hours{12});
        in >> std::ws >> parse("%H %p", h);
        assert(!in.fail() && h == hours{0});
    }
    {
        std::istringstream in{"2016-12-11 11pm"};
        sys_time<hours> tp;
        in >> parse("%F %I%p", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/11} + hours{23});
    }
    {
        std::istringstream in{"1986-12-01 01:01:01 pm"};
        sys_time<seconds> tp;
        in >> parse("%Y-%m-%d %I:%M:%S %p", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{1986_y/12/01} + hours{13} + minutes{01} + seconds{01});
    }
    {
        std::istringstream in{"1986-12-01 01:01:01"};
        sys_time<seconds> tp;
        in >> parse("%Y-%m-%d %I:%M:%S", tp);
        // The test will fail because %I needs the %p option to shows if it is AM or PM
        assert(in.fail());
    }
    {
        std::istringstream in{"Sep 16, 2025 10:29:51 PM -0300"};
        sys_time<seconds> tp;
        in >> parse("%b %d, %Y %I:%M:%S %p %z", tp);
        assert(!in.fail());
        assert(tp == sys_days{2025_y/September/17} + hours{1} + minutes{29} + seconds{51});
    }
    {
        std::istringstream in{"Sep 16, 2025 10:29:51 AM -0300"};
        sys_time<seconds> tp;
        in >> parse("%b %d, %Y %I:%M:%S %p %z", tp);
        assert(!in.fail());
        assert(tp == sys_days{2025_y/September/16} + hours{13} + minutes{29} + seconds{51});
    }
}

void
test_r()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"2016-12-26 1:36:57 pm"};
        sys_seconds tp;
        in >> parse("%F %r", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26} + hours{13} + minutes{36} + seconds{57});
    }
}

void
test_R()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"2016-12-26 13:36"};
        sys_seconds tp;
        in >> parse("%F %R", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26} + hours{13} + minutes{36});
    }
}

void
test_U()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"2016-52-1"};
        sys_days tp;
        in >> parse("%Y-%U-%w", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26});
    }
}

void
test_W()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"2016-52-1"};
        sys_days tp;
        in >> parse("%Y-%W-%w", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26});
    }
}

void
test_GV()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"2016-52-1"};
        sys_days tp;
        in >> parse("%G-%V-%w", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26});
    }
    {
        std::istringstream in{"2016-52-1"};
        sys_days tp;
        in >> parse("%G-%V-%w", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26});
    }
    {
        std::istringstream in{"20 16-52-1"};
        sys_days tp;
        in >> parse("%C %g-%V-%w", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26});
    }
    {
        std::istringstream in{"20 16-52-1"};
        sys_days tp;
        in >> parse("%C %g-%V-%u", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26});
    }
    {
        std::istringstream in{"2020-53-7"};
        sys_days tp;
        in >> parse("%G-%V-%u", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2021_y/1/3});
    }
    {
        // 2021 has no week 53
        std::istringstream in{"2021-53-1"};
        sys_days tp;
        in >> parse("%G-%V-%u", tp);
        assert(in.fail());
        assert(!in.bad());
        assert(tp == sys_days{});
    }
    {
        std::istringstream in{"2021-00-1"};
        sys_days tp;
        in >> parse("%G-%V-%u", tp);
        assert(in.fail());
        assert(!in.bad());
        assert(tp == sys_days{});
    }
}

void
test_Y()
{
    using namespace date;
    using namespace std::chrono;
    {
        std::istringstream in{"2026"};
        year y;
        in >> parse("%Y", y);
        assert(!in.fail());
        assert(!in.bad());
        assert(y == 2026_y);
    }
    {
        std::istringstream in{"32767"};
        year y;
        in >> parse("%Y", y);
        assert(!in.fail());
        assert(!in.bad());
        assert(y == 3276_y);
    }
    {
        std::istringstream in{"32767"};
        year y;
        in >> parse("%5Y", y);
        assert(!in.fail());
        assert(!in.bad());
        assert(y == 32767_y);
    }
    {
        std::istringstream in{"32768"};
        year y{};
        in >> parse("%5Y", y);
        assert(in.fail());
        assert(!in.bad());
        assert(y == 0_y);
    }
    {
        std::istringstream in{"32767"};
        year y{};
        in >> parse("%6Y", y);
        assert(!in.fail());
        assert(!in.bad());
        assert(y == 32767_y);
    }
    {
        std::istringstream in{"32767"};
        year y{};
        in >> parse("%10Y", y);
        assert(!in.fail());
        assert(!in.bad());
        assert(y == 32767_y);
    }
    {
        std::istringstream in{"32767"};
        year y{};
        in >> parse("%100Y", y);
        assert( in.fail());
        assert(!in.bad());
        assert(y == 0_y);
    }
    {
        std::istringstream in{"-32767"};
        year y{};
        in >> parse("%5Y", y);
        assert(!in.fail());
        assert(!in.bad());
        assert(y == -3276_y);
    }
    {
        std::istringstream in{"-32767"};
        year y{};
        in >> parse("%6Y", y);
        assert(!in.fail());
        assert(!in.bad());
        assert(y == -32767_y);
    }
    {
        std::istringstream in{"-32768"};
        year y{};
        in >> parse("%6Y", y);
        assert( in.fail());
        assert(!in.bad());
        assert(y == 0_y);
    }
}

void
test_z()
{
    using namespace date;
    using namespace std::chrono;
    using date::local_seconds, date::local_days;
    {
        std::istringstream in{"2016-12-26 15:53:22 -0500"};
        sys_seconds tp;
        in >> parse("%F %T %z", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26} + hours{20} + minutes{53} + seconds{22});
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 -0500"};
        local_seconds tp;
        in >> parse("%F %T %z", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == local_days{2016_y/12/26} + hours{15} + minutes{53} + seconds{22});
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 -05:00"};
        sys_seconds tp;
        in >> parse("%F %T %Ez", tp);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == sys_days{2016_y/12/26} + hours{20} + minutes{53} + seconds{22});
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 -+500"};
        sys_seconds tp;
        in >> parse("%F %T %z", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 -+500"};
        sys_seconds tp;
        in >> parse("%F %T %Ez", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 --500"};
        sys_seconds tp;
        in >> parse("%F %T %z", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 --500"};
        sys_seconds tp;
        in >> parse("%F %T %Ez", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 -0459"};
        sys_seconds tp;
        in >> parse("%F %T %z", tp);
        assert(!in.fail());
        assert(tp == sys_days{2016_y/12/26} + hours{20} + minutes{52} + seconds{22});
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 -0460"};
        sys_seconds tp;
        in >> parse("%F %T %z", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 +0099"};
        sys_seconds tp;
        in >> parse("%F %T %z", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 -4:60"};
        sys_seconds tp;
        in >> parse("%F %T %Ez", tp);
        assert(in.fail());
    }
    {
        std::istringstream in{"2016-12-26 15:53:22 +1:99"};
        sys_seconds tp;
        in >> parse("%F %T %Ez", tp);
        assert(in.fail());
    }
}

void
test_Z()
{
    using namespace date;
    using namespace std::chrono;
    using date::local_seconds, date::local_days;
    {
        std::string a;
        std::istringstream in{"2016-12-26 15:53:22 word"};
        local_seconds tp;
        in >> parse("%F %T %Z", tp, a);
        assert(!in.fail());
        assert(!in.bad());
        assert(tp == local_days{2016_y/12/26} + hours{15} + minutes{53} + seconds{22});
        assert(a == "word");
    }
}

void
test_trailing_Z()
{
    std::string format = "%FT%TZ";
    std::string datetime = "2017-2-15T13:13:13";
    std::istringstream input(datetime);
    date::sys_seconds tp;
    input >> date::parse(format, tp);
    assert(input.fail());
    assert(input.eof());
}

void
test_leading_ws()
{
    using namespace std;
    using namespace date;
    istringstream in{"05/04/17 5/4/17"};
    year_month_day d1, d2;
    in >> parse("%D", d1) >> parse("%n%D", d2);
    assert(d1 == may/4/2017);
    assert(d2 == may/4/2017);
}

void
test_space()
{
    using namespace std;
    using namespace date;
    {
        istringstream in{"05/04/17"};
        year_month_day d1;
        in >> parse(" %D", d1);
        assert(d1 == may/4/2017);
    }
    {
        istringstream in{" 05/04/17"};
        year_month_day d1;
        in >> parse(" %D", d1);
        assert(d1 == may/4/2017);
    }
    {
        istringstream in{"  05/04/17"};
        year_month_day d1;
        in >> parse(" %D", d1);
        assert(d1 == may/4/2017);
    }
}

void
test_n()
{
    using namespace std;
    using namespace date;
    {
        istringstream in{"05/04/17"};
        year_month_day d1;
        in >> parse("%n%D", d1);
        assert(in.fail());
    }
    {
        istringstream in{" 05/04/17"};
        year_month_day d1;
        in >> parse("%n%D", d1);
        assert(d1 == may/4/2017);
    }
    {
        istringstream in{"  05/04/17"};
        year_month_day d1;
        in >> parse("%n%D", d1);
        assert(in.fail());
    }
    {
        wistringstream in{wstring(1, static_cast<wchar_t>(0x10FFFF)) + L"05/04/17"};
        year_month_day d1;
        in >> parse(L"%n%D", d1);
        assert(in.fail());
    }
}

void
test_t()
{
    using namespace std;
    using namespace date;
    {
        istringstream in{"05/04/17"};
        year_month_day d1;
        in >> parse("%t%D", d1);
        assert(d1 == may/4/2017);
    }
    {
        istringstream in{" 05/04/17"};
        year_month_day d1;
        in >> parse("%t%D", d1);
        assert(d1 == may/4/2017);
    }
    {
        istringstream in{"  05/04/17"};
        year_month_day d1;
        in >> parse("%t%D", d1);
        assert(in.fail());
    }
    {
        wistringstream in{wstring(1, static_cast<wchar_t>(0x10FFFF)) + L"05/04/17"};
        year_month_day d1;
        in >> parse(L"%t%D", d1);
        assert(in.fail());
    }
}

void
test_wide_non_ascii()
{
    using namespace std;
    using namespace date;
    using namespace std::chrono;
    {
        // The low byte of U+2020 is a space, but the dagger is a literal.
        wistringstream in{L"2017-05-04\u202001:02:03"};
        local_seconds tp;
        in >> parse(L"%F\u2020%T", tp);
        assert(!in.fail());
        assert(tp == local_days{2017_y/may/4} + 1h + 2min + 3s);
    }
    {
        wistringstream in{L"2017-05-04 01:02:03"};
        local_seconds tp;
        in >> parse(L"%F\u2020%T", tp);
        assert(in.fail());
    }
    {
        // U+0132 U+0130 U+0132 U+0136 are not digits
        wistringstream in{L"\u0132\u0130\u0132\u0136-01-02"};
        year_month_day d1;
        in >> parse(L"%F", d1);
        assert(in.fail());
    }
    {
        wistringstream in{L"2017-05-04 10:00:\u0130\u0135"};
        sys_seconds tp;
        in >> parse(L"%F %T", tp);
        assert(in.fail());
    }
    {
        wistringstream in{L"2017-05-04 10:00:00 \u012B\u0130\u0135\u0133\u0130"};
        sys_seconds tp;
        in >> parse(L"%F %T %z", tp);
        assert(in.fail());
    }
    {
        // U+0150 U+014D: low bytes are 'P' and 'M'
        wistringstream in{L"2017-05-04 01:00 \u0150\u014D"};
        local_seconds tp;
        in >> parse(L"%F %I:%M %p", tp);
        assert(in.fail());
    }
    {
        wistringstream in{L"2017-05-04 01:00 PM"};
        local_seconds tp;
        in >> parse(L"%F %I:%M %p", tp);
        assert(!in.fail());
        assert(tp == local_days{2017_y/may/4} + 13h);
    }
}

void
test_overflow_parse()
{
    using namespace date;
    auto parse_fails = [](const char* fmt, const std::string& in) {
        std::istringstream is{in};
        year_month_day ymd{};
        std::string abbrev;
        std::chrono::minutes offset{0};
        from_stream(is, fmt, ymd, &abbrev, &offset);
        return is.fail();
    };
    auto parse_ok = [](const char* fmt, const std::string& in,
                       year_month_day expected) {
        std::istringstream is{in};
        year_month_day ymd{};
        std::string abbrev;
        std::chrono::minutes offset{0};
        from_stream(is, fmt, ymd, &abbrev, &offset);
        return !is.fail() && ymd == expected && ymd.ok();
    };
    // Hostile: overflow / out-of-range fields must set failbit, not UB
    // or wrap to a valid date (29 cells).
    assert(parse_fails("%11Y","-2147483648"));
    assert(parse_fails("%11C","-2147483648"));
    assert(parse_fails("%11G","-2147483648"));
    assert(parse_fails("%10Y-%2m-%2d","4294967297-02-15"));
    assert(parse_fails("%4Y-%10m-%2d","2024-4294967297-15"));
    assert(parse_fails("%4Y-%2m-%10d","2024-02-4294967311"));
    assert(parse_fails("%10Y-%2m-%2d","2147483648-02-15"));
    assert(parse_fails("%99Y-%2m-%2d",std::string(99,'9')+"-02-15"));
    assert(parse_fails("%5G-W%V-%u","99999-W01-1"));
    assert(parse_fails("%6G-W%V-%u","-99999-W01-1"));
    assert(parse_fails("%5G-W%V-%u","65537-W01-1"));
    assert(parse_fails("%5G-W%V-%u","32768-W01-1"));
    assert(parse_fails("%6G-W%V-%u","-32768-W01-1"));
    assert(parse_fails("%11G-W%V-%u","-2147483647-W01-1"));
    assert(parse_fails("%5G-%Y-%m-%d","99999-2021-01-04"));
    assert(parse_fails("%8C %y","30000000 21"));
    assert(parse_fails("%8C %g %V %u","30000000 21 01 1"));
    assert(parse_fails("%10V %5G %u","2147483647 2021 1"));
    assert(parse_fails("%10U %5Y %u","2147483647 2021 1"));
    assert(parse_fails("%10W %5Y %u","2147483647 2021 1"));
    assert(parse_fails("%10j %5Y","2147483647 2021"));
    assert(parse_ok("%G-W%V-%u","2021-W01-1",year{2021}/1/4));
    assert(parse_ok("%5G-W%V-%u","32767-W01-1",year{32767}/1/2));
    assert(parse_ok("%6G-W%V-%u","-32767-W01-1",year{-32767}/1/3));
    assert(parse_ok("%4Y-%2m-%2d","2024-02-29",year{2024}/2/29));
    assert(parse_ok("%5Y-%2m-%2d","-0044-03-15",year{-44}/3/15));
    assert(parse_ok("%5Y-%2m-%2d","32767-12-31",year{32767}/12/31));
    assert(parse_ok("%99Y-%2m-%2d",std::string(95,'0')+"2024-02-29",year{2024}/2/29));
    assert(parse_ok("%C %y-%m-%d","20 24-02-29",year{2024}/2/29));
    assert(parse_ok("%4C %y-%m-%d","0327 67-12-31",year{32767}/12/31));
    assert(parse_ok("%Y-%j","2024-060",year{2024}/2/29));
    assert(parse_ok("%Y %U %w","2021 01 1",year{2021}/1/4));
    assert(parse_ok("%Y %W %w","2021 01 1",year{2021}/1/4));
    assert(parse_fails("%11Y %y","-2147483647 21"));
    assert(parse_fails("%11G %g","-2147483647 21"));
    assert(parse_fails("%11Y %y","-2147483549 21"));
    assert(parse_fails("%10Y %y","2147483647 99"));
    assert(parse_fails("%10G %g","2147483647 99"));
    assert(parse_fails("%8C %y","21474836 99"));
    assert(parse_fails("%8C %g %V %u","21474836 99 01 1"));
    assert(parse_fails("%9C %y","-21474837 52"));
    assert(parse_ok("%5Y %y %5G-W%V-%u","99999 99 2021-W01-1",year{2021}/1/4));
    assert(parse_ok("%9C %y %5G-W%V-%u","-21474837 21 2021-W01-1",year{2021}/1/4));
    assert(parse_ok("%8C %y %5G-W%V-%u","21474836 47 2021-W01-1",year{2021}/1/4));
    assert(parse_ok("%5Y %y-%m-%d","2024 24-02-29",year{2024}/2/29));
    assert(parse_ok("%5Y %y-%m-%d","-0044 44-03-15",year{-44}/3/15));
    assert(parse_ok("%5G %g-W%V-%u","2021 21-W01-1",year{2021}/1/4));
}


int
main()
{
    test_a();
    test_b();
    test_c();
    test_C();
    test_d();
    test_D();
    test_F();
    test_H();
    test_HI();
    test_Ip();
    test_j();
    test_m();
    test_M();
    test_p();
    test_r();
    test_R();
    test_S();
    test_T();
    test_U();
    test_W();
    test_GV();
    test_x();
    test_X();
    test_Y();
    test_z();
    test_Z();
    test_trailing_Z();
    test_leading_ws();
    test_space();
    test_n();
    test_t();
    test_wide_non_ascii();
    test_overflow_parse();
}
