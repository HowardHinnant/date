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

// zic accepts u, g or z after a rule's AT time (or a zone's UNTIL time) to
// mean universal time, s for standard time, and w or nothing for wall time.

#include "tz_private.h"
#include <cassert>
#include <string>

#if !USE_OS_TZDB

static
date::detail::tz
at_zone(const std::string& at)
{
    date::detail::Rule r{"Rule\tX\t2000\tmax\t-\tMar\tlastSun\t" + at + "\t1:00\tS"};
    return r.mdt().zone();
}

#endif  // !USE_OS_TZDB

int
main()
{
#if !USE_OS_TZDB
    using date::detail::tz;
    assert(at_zone("1:00")  == tz::local);
    assert(at_zone("1:00w") == tz::local);
    assert(at_zone("1:00s") == tz::standard);
    assert(at_zone("1:00u") == tz::utc);
    assert(at_zone("1:00g") == tz::utc);
    assert(at_zone("1:00z") == tz::utc);
#endif  // !USE_OS_TZDB
}
