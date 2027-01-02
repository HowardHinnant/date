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

// Wide formats give the same text as narrow ones, also with ONLY_C_LOCALE=1,
// where date.h has its own names for weekdays, months and AM/PM.

#include "date.h"
#include <cassert>
#include <sstream>
#include <string>

std::wstring
widen(const std::string& s)
{
    return std::wstring(s.begin(), s.end());
}

int
main()
{
    using namespace date;
    using namespace std::chrono;

    auto const morning = sys_days{2021_y/March/9} + hours{1} + milliseconds{2345};
    auto const evening = morning + hours{12};
    for (auto tp : {morning, evening})
    {
        for (std::string fmt : {"%a %A", "%b %B %h", "%c", "%x %X", "%p", "%r", "%F %T %Z"})
            assert(format(widen(fmt), tp) == widen(format(fmt, tp)));

        decltype(tp) parsed;
        std::wistringstream in{format(L"%A, %d %B %Y %I:%M:%S %p", tp)};
        in >> parse(L"%A, %d %B %Y %I:%M:%S %p", parsed);
        assert(!in.fail());
        assert(parsed == tp);
    }

    std::wostringstream os;
    os << March << ' ' << Tuesday << ' ' << March/Tuesday[last];
    assert(os.str() == L"Mar Tue Mar/Tue[last]");
}
