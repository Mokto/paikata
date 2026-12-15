#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <string>

class Exporter {
public:
    void run(const std::string &format, const std::string &target)
    {
        std::string command = "convert --format " + format + " " + target;
        // ruleid: c-command-injection
        std::system(command.c_str());
        // ok: c-command-injection
        std::system("sync");
        // ruleid: c-format-string
        std::printf(target.c_str());
        // ok: c-format-string
        std::printf("%s\n", target.c_str());
    }

    void prompt()
    {
        char answer[16];
        char label[32];
        // ruleid: c-unbounded-copy
        std::cin >> answer;
        std::cin.width(sizeof label);
        // ok: c-unbounded-copy
        std::cin >> label;
        std::string line;
        // ok: c-unbounded-copy
        std::cin >> line;
    }

    int token()
    {
        // ruleid: c-insecure-random
        int csrf_token = std::rand();
        // ok: c-insecure-random
        int jitter = std::rand() % 100;
        // ruleid: c-insecure-temp-file
        const char *name = std::tmpnam(nullptr);
        // ok: c-insecure-temp-file
        std::FILE *scratch = std::tmpfile();
        return csrf_token + jitter;
    }
};
