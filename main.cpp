#include "protect.hpp"

int main() {
    BRKIDA;

    gaynigger::Bait();                              // fake string bait
    gaynigger::Guard();                             // anti-debug / anti-VM / harden process
    gaynigger::StartWatch();                        // periodic hostile-environment recheck
    gaynigger::Arm();                               // ABS SHIELD: hide thread, patch DbgBreakPoint, seal .text, shield headers
    gaynigger::StartAllThreads(GetConsoleWindow()); // all runtime defense threads

    if (!gaynigger::EnvironmentOk())                // VMP + timing / debugger checks
        return 0;

    if (!gaynigger::RunRuntimeDefenseChecks())      // analysis-tool scan
        return 1;

    auto diagnostics = gaynigger::BuildStartupDefenseDiagnostics();
    auto probe = gaynigger::RunProbe();

    uint32_t live = 0;
    gaynigger::VerifyStamp(&live);
    char prefix[8];
    gaynigger::UnlockPrefix(prefix, live, gaynigger::StampedHash(), gaynigger::FoldDirty(probe));
}
