#include "hh_scanner.h"

#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <codecvt>
#include <locale>
#include <time.h>
#include <errno.h>
#include <tlhelp32.h>

#include "util/suspend.h"
#include "util/time_util.h"
#include "term_util.h"
#include "util/process_util.h"

#include <paramkit.h>
#include <mutex>

#define PID_FIELD_SIZE 8

using namespace pesieve;

namespace files_util {

    std::string join_path(const std::string &baseDir, const std::string &subpath)
    {
        std::stringstream stream;
        if (baseDir.length() > 0) {
            stream << baseDir;
            stream << "\\";
        }
        stream << subpath;
        return stream.str();
    }

    std::string make_dir_name(const std::string &baseDir, time_t timestamp)
    {
        std::stringstream stream;
        if (baseDir.length() > 0) {
            stream << baseDir;
            stream << "\\";
        }
        stream << "scan_";
        stream << timestamp;
        return stream.str();
    }

    bool set_output_dir(t_params &args, const std::string &new_dir)
    {
        const size_t new_len = new_dir.length();
        if (!new_len) return false;

        const char* new_dir_cstr = new_dir.c_str();
        size_t buffer_len = sizeof(args.output_dir) - 1; //leave one char for '\0'
        if (new_len > buffer_len) return false;

        memset(args.output_dir, 0, sizeof(args.output_dir));
        memcpy(args.output_dir, new_dir_cstr, new_len);
        return true;
    }

    bool write_to_file(const std::string &report_path, const std::wstring &summary_str, const bool append)
    {
        errno = 0;
        std::ofstream final_report;
        if (append) {
            final_report.open(report_path, std::ios_base::app);
        }
        else {
            final_report.open(report_path);
        }
        if (final_report.is_open()) {
            final_report << hh::util::wstring_to_utf8(summary_str);
            final_report.close(); // the pending data is written here
            if (!final_report.fail()) return true;
        }
        const bool is_full = (errno == ENOSPC);
        std::cerr << "[ERROR] Could not save the file: " << report_path
            << (is_full ? " (no space left on the disk)" : "") << std::endl;
        return false;
    }
}; // namespace files_util 

namespace util {

    bool is_searched_name(const WCHAR* processName, const std::set<std::wstring> &names_list)
    {
        for (auto itr = names_list.begin(); itr != names_list.end(); ++itr) {
            const WCHAR* searchedName = itr->c_str();
            if (_wcsicmp(processName, searchedName) == 0) {
                return true;
            }
        }
        return false;
    }

    bool is_searched_pid(long pid, const std::set<long> &pids_list)
    {
        std::set<long>::iterator found = pids_list.find(pid);
        if (found != pids_list.end()) {
            return true;
        }
        return false;
    }

    template <typename TYPE_T>
    std::string list_to_str(const std::set<TYPE_T> &list)
    {
        std::wstringstream stream;

        for (auto itr = list.begin(); itr != list.end(); ) {
            stream << *itr;
            ++itr;
            if (itr != list.end()) {
                stream << ", ";
            }
        }
        return hh::util::wstring_to_utf8(stream.str());
    }

}; //namespace util

//----

HHScanner::HHScanner(t_hh_params& _args, time_t _initTime)
    : hh_args(_args), initTime(_initTime)
{
    if (!initTime) {
        initTime = time(NULL);
    }
    isScannerWow64 = process_util::is_wow_64(GetCurrentProcess());
}

bool HHScanner::isScannerCompatibile()
{
#ifndef _WIN64
    if (process_util::is_wow_64(GetCurrentProcess())) {
        return false;
    }
#endif
    return true;
}

bool HHScanner::initOutDir(time_t scan_time)
{
    pesieve::t_params& pesieve_args = hh_args.pesieve_args;
    if (pesieve_args.out_filter == OUT_NO_DIR) return true;
    outDir = hh_args.unique_dir ? files_util::make_dir_name(hh_args.out_dir, scan_time) : hh_args.out_dir;
    if (hh_args.out_dir.empty() || !files_util::set_output_dir(pesieve_args, outDir)) {
        std::cerr << "Empty or oversized output directory" << std::endl;
        return false;
    }
    return true;
}

void HHScanner::printScanRoundStats(size_t found, size_t ignored_count, size_t not_matched_count)
{
#ifdef _DEBUG
    if (!found && not_matched_count) {
        if (!hh_args.quiet) {
            const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
            std::cout << "[WARNING] Some processes were filtered out basing on the defined criteria: " << not_matched_count << " skipped" << std::endl;
        }
    }
#endif
    if (!found && hh_args.names_list.size() > 0) {
        if (!hh_args.quiet) {
            const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
            std::cout << "[WARNING] No process from the list: {" << util::list_to_str(hh_args.names_list) << "} was scanned!" << std::endl;
        }
    }
    if (!found && hh_args.pids_list.size() > 0) {
        if (!hh_args.quiet) {
            const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
            std::cout << "[WARNING] No process from the list: {" << util::list_to_str(hh_args.pids_list) << "} was scanned!" << std::endl;
        }
    }
    if (ignored_count > 0) {
        if (!hh_args.quiet) {
            std::string info1 = (ignored_count > 1) ? "processes" : "process";
            std::string info2 = (ignored_count > 1) ? "were" : "was";
            const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
            std::cout << "[INFO] " << std::dec << ignored_count << " " << info1 << " " << info2 << " ignored!" << std::endl;
        }
    }
}

void HHScanner::scanProcesses(HHScanReport &my_report)
{
    size_t scanned_count = 0;
    size_t ignored_count = 0;
    size_t filtered_count = 0;

    // Must be retrieved before the snapshot: a process started later may not be the one from the list.
    GetSystemTimeAsFileTime(&this->snapshotTime);
    HANDLE hProcessSnapShot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hProcessSnapShot == INVALID_HANDLE_VALUE) {
        my_report.enumerationError = GetLastError();
        return;
    }

    PROCESSENTRY32 pe32 = { 0 };
    pe32.dwSize = sizeof(PROCESSENTRY32);

    BOOL available = Process32First(hProcessSnapShot, &pe32);
    while (available) {
        if (pe32.th32ProcessID != 0) {
            const t_single_scan_status stat = scanNextProcess(pe32.th32ProcessID, pe32.szExeFile, my_report);
            if (stat == SSCAN_IGNORED) ignored_count++;
            if (stat == SSCAN_NOT_MATCH) filtered_count++;
            if (stat == SSCAN_SUCCESS) scanned_count++;
            if (stat == SSCAN_ERROR0) my_report.selectionErrors++;
        }
        available = Process32Next(hProcessSnapShot, &pe32);
    }
    const DWORD err = GetLastError();
    if (err != ERROR_NO_MORE_FILES) {
        my_report.enumerationError = err;
    }
    //close the handles
    CloseHandle(hProcessSnapShot);

    printScanRoundStats(scanned_count, ignored_count, filtered_count);
}

void HHScanner::printSingleReport(pesieve::t_report& report)
{
    if (hh_args.quiet) return;

    if (report.errors == pesieve::ERROR_SCAN_FAILURE) {
        const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
        WORD old_color = hh::util::set_color(MAKE_COLOR(SILVER, DARK_RED));
        if (report.errors == pesieve::ERROR_SCAN_FAILURE) {
            std::cout << "[!] Could not access: " << std::dec << report.pid;
        }
        hh::util::set_color(old_color);
        std::cout << std::endl;
        return;
    }
#ifndef _WIN64
    if (report.is_64bit) {
        const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
        WORD old_color = hh::util::set_color(MAKE_COLOR(SILVER, DARK_MAGENTA));
        std::cout << "[!] Partial scan: " << std::dec << report.pid << " : " << (report.is_64bit ? 64 : 32) << "b";
        hh::util::set_color(old_color);
        std::cout << std::endl;
    }
#endif
    if (report.suspicious) {
        int color = YELLOW;
        if (report.replaced || report.implanted) {
            color = RED;
        }
        if (report.is_managed) {
            color = MAKE_COLOR(color, DARK_BLUE);
        }
        const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
        WORD old_color = hh::util::set_color(color);
        std::cout << ">> Detected: " << std::dec << report.pid;
        if (report.is_managed) {
            std::cout << " [.NET]";
        }
        hh::util::set_color(old_color);
        std::cout << std::endl;
    }
}

bool is_arch_ok(const t_process_type& process_arch, const bool is_process_wow64)
{
    if (process_arch == PROCESS_ALL) {
        return true;
    }
#ifdef _WIN64
    static const int is_curr_wow = false;
    static const int is_curr_32 = false;
    if (process_arch == PROCESS_32BIT && is_process_wow64) {
        return true;
    }
    if (process_arch == PROCESS_64BIT && !is_process_wow64) {
        return true;
    }
#else
    static const int is_curr_wow = process_util::is_wow_64(GetCurrentProcess());
    static const int is_curr_32 = true;
    if (is_curr_wow) {
        if (is_process_wow64 == is_curr_wow) {
            if (process_arch == PROCESS_32BIT) return true;
        }
        else {
            if (process_arch == PROCESS_64BIT) return true;
        }
    }
    else if (process_arch == PROCESS_32BIT) {
        return true; // 32-bit system: all the processes are 32-bit
    }
#endif
    return false;
}

t_single_scan_status HHScanner::shouldScanProcess(const hh_params &hh_args, const time_t hh_initTime, const DWORD pid, const WCHAR* exe_file)
{
    // Exclusions apply to explicit targets and ETW workers too.
    if (!hh_args.ignored_names_list.empty() && util::is_searched_name(exe_file, hh_args.ignored_names_list)) {
        return SSCAN_IGNORED;
    }
    if ((!hh_args.names_list.empty() || !hh_args.pids_list.empty())
        && !util::is_searched_name(exe_file, hh_args.names_list)
        && !util::is_searched_pid(pid, hh_args.pids_list)) {
        return SSCAN_NOT_MATCH;
    }

    const bool check_time = (hh_args.ptimes != TIME_UNDEFINED) ? true : false;
    // filter by the time
    
    if (check_time) { // if the parameter was set
        const time_t process_time = static_cast<time_t>(util::process_start_time(pid));
        if (process_time == INVALID_TIME) return SSCAN_ERROR0; //skip process if cannot retrieve the time

        // if HH was started after the process
        if (hh_initTime > process_time) {
            time_t time_diff = hh_initTime - process_time;
            if (time_diff > hh_args.ptimes) return SSCAN_NOT_MATCH; // skip process created before the supplied time
        }
    }
    return SSCAN_READY;
}

t_single_scan_status HHScanner::scanNextProcess(DWORD pid, WCHAR* exe_file, HHScanReport &my_report)
{
    const t_single_scan_status res = HHScanner::shouldScanProcess(hh_args, this->initTime, pid, exe_file);
    if (res != SSCAN_READY) {
        return res;
    }
    bool known = false;
    const bool is_process_wow64 = process_util::is_wow_64_by_pid(pid, known);
    if (hh_args.process_arch != PROCESS_ALL) {
#ifndef _WIN64
        bool hostKnown = false;
        const bool wow = process_util::is_wow_64(GetCurrentProcess(), &hostKnown);
        if (!hostKnown) return SSCAN_ERROR0;
        if (!wow) known = true; // on native x86 all targets are 32-bit
#endif
        if (!known) return SSCAN_ERROR0;
        if (!is_arch_ok(hh_args.process_arch, is_process_wow64)) return SSCAN_IGNORED;
    }
    if (!hh_args.quiet) {
        const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
        std::cout << ">> Scanning PID: "
            << std::setw(PID_FIELD_SIZE) << std::dec << pid
            << " : " << hh::util::wstring_to_utf8(exe_file);

        if (is_process_wow64) {
            std::cout << " : 32b";
        }
        std::cout << std::endl;
    }
    //perform the scan:
    pesieve::t_params &pesieve_args = this->hh_args.pesieve_args;
    pesieve_args.pid = pid;

    std::shared_ptr<void> original;
    if (hh_args.suspend_suspicious || hh_args.kill_suspicious) {
        original = process_util::watch_target(pid, exe_file, this->snapshotTime);
    }
    pesieve::t_report report = PESieve_scan(&pesieve_args);
    if (report.suspicious && (hh_args.suspend_suspicious || hh_args.kill_suspicious)) {
        if (original && report.pid == pid && report.errors != pesieve::ERROR_SCAN_FAILURE
            && WaitForSingleObject(original.get(), 0) == WAIT_TIMEOUT) {
            my_report.actionTargets.emplace(pid, original);
        }
        else {
            std::cerr << "Skipping action for unverified PID " << pid << std::endl;
        }
    }
    my_report.appendReport(report, exe_file);

    printSingleReport(report);
    if (report.errors != pesieve::ERROR_SCAN_FAILURE) {
        return SSCAN_SUCCESS;
    }
    return SSCAN_ERROR1;
}

HHScanReport* HHScanner::scan()
{
    const time_t scan_start = time(NULL); //start time of the current scan
    // In the ETW mode each event may trigger a scan: use one directory for the whole session.
    if (!initOutDir(hh_args.etw_scan ? this->initTime : scan_start)) return nullptr;

    HHScanReport *my_report = new HHScanReport(GetTickCount(), scan_start);
    scanProcesses(*my_report);

    my_report->setEndTick(GetTickCount(), time(NULL));
    return my_report;
}

bool HHScanner::writeToLog(HHScanReport* hh_report)
{
    if (!hh_args.log) {
        return false;
    }

    std::wstringstream stream;
    hh_report->toString(stream, pesieve::SHOW_ALL);

    static std::mutex logMutx;
    const std::lock_guard<std::mutex> lock(logMutx);
    return files_util::write_to_file("hollows_hunter.log", stream.str(), true);
}

void HHScanner::summarizeScan(HHScanReport *hh_report, const pesieve::t_results_filter rfilter)
{
    if (!hh_report) return;
    std::wstringstream summary_str;

    if (!this->hh_args.json_output) {
        hh_report->toString(summary_str, rfilter);
        std::cout << hh::util::wstring_to_utf8(summary_str.str()) << std::flush;
    }
    else {
        hh_report->toJSON(summary_str, this->hh_args);
        std::cout << hh::util::wstring_to_utf8(summary_str.str()) << std::flush;
    }

    if (hh_args.pesieve_args.out_filter != OUT_NO_DIR) {
        //file the same report into the directory with dumps:
        if (hh_report->countReports(rfilter)) {
            std::string report_path = files_util::join_path(this->outDir, "summary.json");

            static std::mutex summaryMutx;
            const std::lock_guard<std::mutex> lock(summaryMutx);
            //TODO: fix JSON formatting for the appended reports
            std::wstringstream summary_str1;
            hh_report->toJSON(summary_str1, this->hh_args);
            files_util::write_to_file(report_path, summary_str1.str(), true);
        }
    }
    if (hh_args.log) {
        writeToLog(hh_report);
    }
    if (hh_args.suspend_suspicious) {
        process_util::suspend_suspicious(hh_report->actionTargets);
    }
    if (hh_args.kill_suspicious) {
       process_util::kill_suspicious(hh_report->actionTargets);
    }
}
