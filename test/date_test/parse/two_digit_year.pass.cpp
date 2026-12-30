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

// Parsing %y (or %g) together with %Y (or %G), but without %C, takes the
// century from %Y.  Negative multiples of 100 must land in the same century
// that %C formats them in:  -100 is in century -01, so "-0100 00" is -100.

#include "date.h"

#include <cassert>
#include <sstream>

int
main()
{
    using namespace date;
    {
        std::istringstream in{"-0100 00-03-01"};
        year_month_day ymd;
        in >> parse("%5Y %y-%m-%d", ymd);
        assert(!in.fail());
        assert(ymd == -100_y/mar/1);
    }
    {
        std::istringstream in{"-2000 00-03-01"};
        year_month_day ymd;
        in >> parse("%5Y %y-%m-%d", ymd);
        assert(!in.fail());
        assert(ymd == -2000_y/mar/1);
    }
    {
        std::istringstream in{"-0101 01-03-01"};
        year_month_day ymd;
        in >> parse("%5Y %y-%m-%d", ymd);
        assert(!in.fail());
        assert(ymd == -101_y/mar/1);
    }
    {
        // %y disagrees with %Y
        std::istringstream in{"-0100 01-03-01"};
        year_month_day ymd = 2017_y/may/4;
        in >> parse("%5Y %y-%m-%d", ymd);
        assert(in.fail());
        assert(ymd == 2017_y/may/4);
    }
    {
        std::istringstream in{"-0100 00-W10-1"};
        year_month_day ymd;
        in >> parse("%5G %g-W%V-%u", ymd);
        assert(!in.fail());
        assert(format("%G %g-W%V-%u", ymd) == "-0100 00-W10-1");
    }
    for (int y = -1000; y <= 1000; ++y)
    {
        year_month_day ymd = year{y}/mar/1;
        std::istringstream in{format("%Y %y-%m-%d", ymd)};
        year_month_day ymd2;
        in >> parse("%5Y %y-%m-%d", ymd2);
        assert(!in.fail());
        assert(ymd2 == ymd);
    }
}
