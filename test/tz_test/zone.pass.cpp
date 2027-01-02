// The MIT License (MIT)
//
// Copyright (c) 2015, 2016 Howard Hinnant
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

#include "tz.h"
#include "tz_private.h"
#include <cassert>
#include <sstream>
#include <type_traits>

int
main()
{
    using namespace std;
    using namespace date;
    static_assert( is_nothrow_destructible<time_zone>{}, "");
    static_assert(!is_default_constructible<time_zone>{}, "");
    static_assert(!is_copy_constructible<time_zone>{}, "");
    static_assert(!is_copy_assignable<time_zone>{}, "");
    static_assert( is_nothrow_move_constructible<time_zone>{}, "");
    static_assert( is_nothrow_move_assignable<time_zone>{}, "");

#if !USE_OS_TZDB && !defined(DATE_BUILD_DLL) && !defined(DATE_USE_DLL)
    using namespace std::chrono;
    using date::detail::MonthDayTime;
    using date::detail::tz;
    const date::year y{2020};
    const MonthDayTime local{jan/3, tz::local};
    const MonthDayTime standard{jan/3, tz::standard};
    MonthDayTime utc;
    istringstream in{"Jan 1 36:00u Jan 1 23:00u"};
    in.exceptions(ios::failbit | ios::badbit);
    in >> utc;

    // Jan 1 at 36:00 UTC is Jan 3 at midnight in UTC+12.
    assert(utc.compare(y, standard, y, hours{12}, minutes{60}) == 0);
    assert(utc.compare(y, local, y, hours{12}, minutes{60}) == 1);
    assert(local.compare(y, utc, y, hours{12}, minutes{60}) == -1);
    assert(utc.compare(y, local, y, hours{12}, minutes{-60}) == -1);

    // A large offset alone can also bridge two calendar dates.
    in >> utc;
    assert(utc.compare(y, standard, y, hours{25}, minutes{0}) == 0);
#endif
}
