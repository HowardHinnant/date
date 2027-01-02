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


// A failed remote_install must leave the installed database as it was.  Nothing is
// downloaded: the archives are made here, and get_tzdb() is not called.

#include "tz.h"

#if HAS_REMOTE_API && !defined(_WIN32)

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>

bool
run(const std::string& cmd)
{
    return std::system(cmd.c_str()) == EXIT_SUCCESS;
}

bool
exists(const std::string& path)
{
    return access(path.c_str(), F_OK) == 0;
}

void
write(const std::string& path, const std::string& contents)
{
    std::ofstream out(path);
    out << contents;
}

std::string
read(const std::string& path)
{
    std::ifstream in(path);
    std::string word;
    in >> word;
    return word;
}

int
main()
{
    char temp[] = "/tmp/remote_install_XXXXXX";
    if (mkdtemp(temp) == nullptr)
        return 1;
    const std::string dir = temp;
    const std::string install = dir + "/tzdata";
    const std::string backup = install + ".remote_install.old";
    const std::string archive = install + "2016b.tar.gz";
    date::set_install(install);

    int failures = 0;
    auto check = [&](bool ok, const char* what)
    {
        if (!ok)
        {
            std::cerr << "failed: " << what << '\n';
            ++failures;
        }
    };
    auto check_kept = [&](const char* what)
    {
        check(!date::remote_install("2016b"), what);
        check(read(install + "/version") == "2016a", what);
        check(exists(install + "/old"), what);
        check(!exists(install + "/new"), what);
        check(!exists(backup), what);
    };

    bool ready = run("mkdir \"" + install + "\" \"" + dir + "/new\"");
    write(install + "/version", "2016a\n");
    write(install + "/old", "");
    write(dir + "/new/new", "");

    check_kept("no archive");

    write(archive, "<html>503 Service Unavailable</html>\n");
    check_kept("damaged archive");

    const std::string make_archive = "tar -czf \"" + archive + "\" -C \"" + dir + "/new\" .";
    ready = run(make_archive) && ready;
    check_kept("archive without a version");

    write(dir + "/new/version", "2016b\n");
    ready = run(make_archive) && ready;
    check(date::remote_install("2016b"), "valid archive");
    check(read(install + "/version") == "2016b", "new version");
    check(exists(install + "/new"), "new file");
    check(!exists(install + "/old"), "old file");
    check(!exists(backup), "backup");

    // With nothing to keep, a failure must not leave an unusable folder behind
    ready = run("rm -R \"" + install + "\" && mkdir \"" + install + "\"") && ready;
    write(archive, "<html>503 Service Unavailable</html>\n");
    check(!date::remote_install("2016b"), "damaged first archive");
    check(!exists(install), "unusable folder");

    check(ready, "setup");
    run("rm -R \"" + dir + "\"");
    return failures != 0;
}

#else  // !HAS_REMOTE_API || defined(_WIN32)

int
main()
{
}

#endif  // !HAS_REMOTE_API || defined(_WIN32)
