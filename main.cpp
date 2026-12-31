#define WIN32_LEAN_AND_MEAN

#ifndef _WIN64
#undef USE_ETW //ETW support works only for 64 bit
#endif //_WIN64

#if (_MSC_VER < 1900)
#undef USE_ETW //ETW not supported
#endif

#include <iostream>
#include <string>

#include "color_scheme.h"
#include "hh_scanner.h"

#include <pe_sieve_types.h>
#include <pe_sieve_return_codes.h>

#include "params_info/params.h"

#include "util/process_privilege.h"
#include "util/strings_util.h"
#include "hh_ver_short.h"

using namespace hhunter::util;

// Global arguments
t_hh_params g_hh_args;

#ifdef USE_ETW
#include "etw_listener.h"
#endif

void compatibility_alert()
{
    hh::util::print_in_color(WARNING_COLOR, "[!] Scanner mismatch! For a 64-bit OS, use the 64-bit version of the scanner!\n");
}

t_pesieve_res deploy_scan()
{
    t_pesieve_res scan_res = PESIEVE_NOT_DETECTED;
    hhunter::util::set_debug_privilege();
    if (g_hh_args.pesieve_args.data >= pesieve::PE_DATA_SCAN_INACCESSIBLE && g_hh_args.pesieve_args.make_reflection == false) {
        hh::util::print_in_color(RED, "[WARNING] Scanning of inaccessible pages is enabled only in the reflection mode!\n");
    }
    if (g_hh_args.etw_scan)
    {
#ifdef USE_ETW
        HHScanner preflight(g_hh_args);
        if (!preflight.initOutDir(time(nullptr))) return PESIEVE_ERROR;
        const char profileIni[] = "HH_ETWProfile.ini";
        ETWProfile profile;
        if (!profile.initProfile(profileIni)) {
            std::cerr << "Cannot read or initialize " << profileIni << std::endl;
            return PESIEVE_ERROR;
        }
        if (!profile.isEnabled()) {
            std::cerr << "Cannot start ETW: the profile (\"" << profileIni << "\") is empty\n";
            return PESIEVE_ERROR;
        }
        std::cout << "ETWProfile defined by:\"" << profileIni << "\"\n";
        if (!ETWstart(profile)) {
            return PESIEVE_ERROR;
        }
#else
        std::cerr << "ETW support is disabled\n";
        return PESIEVE_ERROR;
#endif
    }
    else
    {
        HHScanner hhunter(g_hh_args);
        do {
            HHScanReport *report = hhunter.scan();
            if (!report) return PESIEVE_ERROR;
            hhunter.summarizeScan(report, g_hh_args.pesieve_args.results_filter);
            if (report->countReports(pesieve::SHOW_SUSPICIOUS) > 0) {
                scan_res = PESIEVE_DETECTED;
            }
            else if (!g_hh_args.loop_scanning && (report->enumerationFailed() || !report->countTotal())) {
                scan_res = PESIEVE_ERROR;
            }
            delete report;
            if (!g_hh_args.quiet && !HHScanner::isScannerCompatibile()) {
                compatibility_alert();
            }
        } while (g_hh_args.loop_scanning);
    }
    return scan_res;
}

int main(int argc, char *argv[])
{
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_USER_DIRS);

    g_hh_args.init();

    bool info_req = false;
    HHParams uParams(HH_VERSION_STR);
    if (!uParams.parse(argc, argv)) {
        return PESIEVE_INFO;
    }
    if (!uParams.fillStruct(g_hh_args)) {
        uParams.freeStruct(g_hh_args);
        return PESIEVE_ERROR;
    }

    // if scanning of inaccessible pages was requested, auto-enable reflection mode:
    if (g_hh_args.pesieve_args.data == pesieve::PE_DATA_SCAN_INACCESSIBLE || g_hh_args.pesieve_args.data == pesieve::PE_DATA_SCAN_INACCESSIBLE_ONLY) {
        if (!g_hh_args.pesieve_args.make_reflection) {
            g_hh_args.pesieve_args.make_reflection = true;
            std::cerr << "[WARNING] Scanning of inaccessible pages requested: auto-enabled reflection mode!\n";
        }
    }

    if (!g_hh_args.quiet) {
        print_version(HH_VERSION_STR);
        std::cout << std::endl;
    }
    if (argc < 2) {
        hh::util::print_in_color(WHITE, "Default scan deployed.");
        std::cout << std::endl;
    }
    const t_pesieve_res  res = deploy_scan();
    uParams.freeStruct(g_hh_args);
    return res;
}
