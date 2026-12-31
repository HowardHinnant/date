// The MIT License (MIT)
//
// Copyright (c) 2021 Howard Hinnant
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

// Test Posix::time_zone

#include "tz.h"
#include "ptz.h"
#include <cassert>

bool
is_equal(date::sys_info const& x, date::sys_info const& y)
{
    using namespace std::chrono;
    return x.begin == y.begin &&
           x.end == y.end &&
           x.offset == y.offset &&
           (x.save == minutes{0}) == (y.save == minutes{0}) &&
           x.abbrev == y.abbrev;
}

bool
is_equal(date::local_info const& x, date::local_info const& y)
{
    return x.result == y.result && is_equal(x.first, y.first)
                                && is_equal(x.second, y.second);
}

int
main()
{
    using namespace date;
    using namespace std;
    using namespace std::chrono;
    using date::local_days, date::Sunday, date::last;

    auto tzi = locate_zone("Australia/Sydney");
    Posix::time_zone tzp{"AEST-10AEDT,M10.1.0,M4.1.0/3"};
    auto tp = local_days{2021_y/1/1} + 0s;
    assert(tzp.get_info(tp).result == local_info::unique);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/10/Sunday[1]} + 2h + 30min;
    assert(tzp.get_info(tp).result == local_info::nonexistent);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/4/Sunday[1]} + 2h + 30min;
    assert(tzp.get_info(tp).result == local_info::ambiguous);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/7/1};
    assert(tzp.get_info(tp).result == local_info::unique);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));


    tzi = locate_zone("America/New_York");
    tzp = Posix::time_zone{"EST5EDT,M3.2.0,M11.1.0"};
    tp = local_days{2021_y/1/1};
    assert(tzp.get_info(tp).result == local_info::unique);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/3/Sunday[2]} + 2h + 30min;
    assert(tzp.get_info(tp).result == local_info::nonexistent);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/11/Sunday[1]} + 1h + 30min;
    assert(tzp.get_info(tp).result == local_info::ambiguous);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/7/1};
    assert(tzp.get_info(tp).result == local_info::unique);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));


    tzi = locate_zone("Europe/Dublin");
    tzp = Posix::time_zone{"IST-1GMT0,M10.5.0,M3.5.0/1"};
    tp = local_days{2021_y/1/1};
    assert(tzp.get_info(tp).result == local_info::unique);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/3/Sunday[last]} + 1h + 30min;
    assert(tzp.get_info(tp).result == local_info::nonexistent);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/10/Sunday[last]} + 1h + 30min;
    assert(tzp.get_info(tp).result == local_info::ambiguous);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/7/1};
    assert(tzp.get_info(tp).result == local_info::unique);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    // RFC 9636 allows rule times with hours from -167 to 167, as zic writes
    // them in TZif footers

    tzi = locate_zone("Asia/Jerusalem");
    tzp = Posix::time_zone{"IST-2IDT,M3.4.4/26,M10.5.0"};
    assert(tzp.name() == "IST-2IDT,M3.4.4/26,M10.5.0");
    tp = local_days{2021_y/1/1};
    assert(tzp.get_info(tp).result == local_info::unique);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/3/26} + 2h + 30min;
    assert(tzp.get_info(tp).result == local_info::nonexistent);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2021_y/10/Sunday[last]} + 1h + 30min;
    assert(tzp.get_info(tp).result == local_info::ambiguous);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tzi = locate_zone("America/Nuuk");
    tzp = Posix::time_zone{"<-02>2<-01>,M3.5.0/-1,M10.5.0/0"};
    assert(tzp.name() == "<-02>2<-01>,M3.5.0/-1,M10.5.0/0");
    tp = local_days{2025_y/1/1};
    assert(tzp.get_info(tp).result == local_info::unique);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2025_y/3/29} + 23h + 30min;
    assert(tzp.get_info(tp).result == local_info::nonexistent);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2025_y/10/25} + 23h + 30min;
    assert(tzp.get_info(tp).result == local_info::ambiguous);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    tp = local_days{2025_y/7/1};
    assert(tzp.get_info(tp).result == local_info::unique);
    assert(is_equal(tzi->get_info(tp), tzp.get_info(tp)));

    // RFC 9636 section 3.3.1: all-year DST has no transition at the new year
    for (auto s : {"EST5EDT,0/0,J365/25", "XXX3EDT4,0/0,J365/23"})
    {
        tzp = Posix::time_zone{s};
        for (auto t : {local_days{2024_y/12/31} + 23h + 30min,
                       local_days{2025_y/1/1} + 30min})
        {
            assert(tzp.get_info(t).result == local_info::unique);
            assert(tzp.get_info(t).first.offset == -4h);
        }
    }

    // Asia/Beirut and Europe/Helsinki differ only in the time of the transitions
    assert(Posix::time_zone{"EET-2EEST,M3.5.0/0,M10.5.0/0"} !=
           Posix::time_zone{"EET-2EEST,M3.5.0/3,M10.5.0/4"});
    assert(Posix::time_zone{"EST5EDT,J60/1,300"} != Posix::time_zone{"EST5EDT,J60,300"});
    assert(Posix::time_zone{"EST5EDT,J60,300/1"} != Posix::time_zone{"EST5EDT,J60,300"});
    assert(Posix::time_zone{"EST5EDT,M3.2.0/2,M11.1.0/2:00"} ==
           Posix::time_zone{"EST5EDT,M3.2.0,M11.1.0"});

    // Southern hemisphere DST ends at 2026-12-31 19:00 UTC, in the UTC year before
    tzp = Posix::time_zone{"XXX-6YYY,J154,0"};
    auto info = tzp.get_info(sys_days{2026_y/12/31} + 23h);
    assert(info.offset == 6h);
    assert(info.save == 0min);
    assert(info.abbrev == "XXX");
    assert(info.begin == sys_days{2026_y/12/31} + 19h);
    assert(info.end == sys_days{2027_y/6/2} + 20h);

    // Southern hemisphere DST starts at 2024-01-01 02:00 UTC, in the UTC year after
    tzp = Posix::time_zone{"XXX3YYY,M12.5.0/23,M3.2.0"};
    info = tzp.get_info(sys_days{2024_y/1/1} + 1h);
    assert(info.offset == -3h);
    assert(info.save == 0min);
    assert(info.abbrev == "XXX");
    assert(info.begin == sys_days{2023_y/3/12} + 4h);
    assert(info.end == sys_days{2024_y/1/1} + 2h);

    // DST starts at 2025-12-31 23:00 local time, by the rule for 2026
    tzp = Posix::time_zone{"XXX3YYY,0/-1,J180"};
    auto linfo = tzp.get_info(local_days{2025_y/12/31} + 23h + 30min);
    assert(linfo.result == local_info::nonexistent);
    assert(is_equal(linfo.first, tzp.get_info(sys_days{2026_y/1/1} + 1h)));
    assert(is_equal(linfo.second, tzp.get_info(sys_days{2026_y/1/1} + 2h)));

    // DST ends at 2026-01-01 01:00 local time, by the rule for 2025
    tzp = Posix::time_zone{"XXX-3YYY,J100,J365/25"};
    linfo = tzp.get_info(local_days{2026_y/1/1} + 30min);
    assert(linfo.result == local_info::ambiguous);
    assert(is_equal(linfo.first, tzp.get_info(sys_days{2025_y/12/31} + 20h)));
    assert(is_equal(linfo.second, tzp.get_info(sys_days{2025_y/12/31} + 21h)));
}
