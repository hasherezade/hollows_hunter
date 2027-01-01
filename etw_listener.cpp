#include "etw_listener.h"
#ifdef __USE_ETW__

#include "hh_scanner.h"

#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <future>
#include <thread>
#include <chrono>
#include <memory>
#include <mutex>

#include "util/process_util.h"
#include "util/process_privilege.h"
#include "term_util.h"

#define EXECUTABLE_FLAGS (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)

time_t g_initTime = 0;

// Details of the process taken from the event. Used only if the name cannot be retrieved from the process.
struct ProcessEvent
{
    std::wstring name;
    FILETIME time = { 0 };
};

// The listener owns all per-PID state. Workers publish their completion
// time through the future and never access the map.
class ScanJobs
{
    struct Job {
        time_t started = 0;
        time_t allocation = 0;
        time_t finished = 0;
        std::future<time_t> worker;
        // Do not use std::async: in MSVC it runs on the system thread pool. The scan leaves its thread
        // impersonating (debug privilege), and returning so to the pool raises an exception.
        std::thread thread;
    };
    std::map<DWORD, Job> jobs;
    std::mutex mutex;
    time_t lastSweep = 0;

    static bool recent(time_t now, time_t stamp)
    {
        return stamp && difftime(now, stamp) <= 1;
    }

    // Only collect ready workers here. No process-stop events are required.
    void sweep(time_t now)
    {
        if (now == lastSweep) return;
        lastSweep = now;
        for (auto it = jobs.begin(); it != jobs.end(); ) {
            Job& job = it->second;
            if (job.worker.valid()) {
                if (job.worker.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
                    ++it;
                    continue;
                }
                job.finished = job.worker.get();
                job.thread.join();
            }
            if (!recent(now, job.finished) && !recent(now, job.started) && !recent(now, job.allocation)) {
                it = jobs.erase(it);
            }
            else ++it;
        }
    }

public:
    ~ScanJobs()
    {
        // The providers have stopped. Drain before main frees the string parameters.
        drain();
    }

    // Wait for all the running scans. Call only when no more events can come.
    void drain()
    {
        for (auto& entry : jobs) {
            if (entry.second.thread.joinable()) entry.second.thread.join();
        }
        jobs.clear();
    }

    void reset(DWORD pid)
    {
        std::thread worker;
        {
            std::lock_guard<std::mutex> lock(mutex);
            auto it = jobs.find(pid);
            if (it == jobs.end()) return;
            worker = std::move(it->second.thread);
            jobs.erase(it);
        }
        if (worker.joinable()) worker.join();
    }

    bool delayedLoad(DWORD pid)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = jobs.find(pid);
        return it == jobs.end() || !recent(time(nullptr), it->second.started);
    }

    bool allowAllocation(DWORD pid)
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = jobs.find(pid);
        return it == jobs.end() || !recent(time(nullptr), it->second.allocation);
    }

    void scan(DWORD pid, bool starting = false, bool allocation = false, const ProcessEvent& event = ProcessEvent());
};

bool isAllocationExecutable(std::uint32_t pid, LPVOID baseAddress)
{
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION, FALSE, pid);
    if (!hProcess) return false;

    bool isExec = false;
    
    bool    stop = false;
    PVOID   base = 0;
    LPVOID  addr = baseAddress;
    MEMORY_BASIC_INFORMATION mbi = { 0 };

    do
    {
        if (VirtualQueryEx(hProcess, addr, &mbi, sizeof(MEMORY_BASIC_INFORMATION)) && mbi.AllocationBase)
        {
            // Start of the allocation
            if (!base)
            {
                base = mbi.AllocationBase;
            }

            // Still within?
            if (base == mbi.AllocationBase)
            {
                if (mbi.AllocationProtect & EXECUTABLE_FLAGS || mbi.Protect & EXECUTABLE_FLAGS)
                {
                    if (!g_hh_args.quiet) {
                        const std::lock_guard<std::mutex> lock(g_stdOutMutex);
                        std::cout << "New Executable Section: " << " (" << pid << ") 0x" << std::hex << addr << " Flags=[Alloc: " << mbi.AllocationProtect << " | Now: " << mbi.Protect << "] " << std::dec << std::endl;
                    }
                    isExec = true;
                }

                // Move to next block
                addr = static_cast<char*>(addr) + mbi.RegionSize;
            }
            else
                stop = true;
        }
        else
            stop = true;

    } while (!stop && !isExec);

    CloseHandle(hProcess);
    return isExec;
}


inline std::wstring getProcessName(const DWORD pid)
{
    const size_t MAX_LONG_PATH = 0x8000;
    std::vector<WCHAR> processName(MAX_LONG_PATH, 0);
    if (!process_util::get_process_path(pid, processName.data(), processName.size() - 1)) {
        return L"";
    }
    std::wstring pName(processName.data());
    std::size_t found = pName.find_last_of(L"/\\");
    if (found == std::wstring::npos || found >= pName.length()) {
        return pName;
    }
    return pName.substr(found + 1);
}


bool isWatchedProcess(const DWORD pid, const std::wstring& name)
{
    // some of the kernel events are not associated with any process
    if (pid == 0 || pid == DWORD(-1)) return false;

    const t_single_scan_status res = HHScanner::shouldScanProcess(g_hh_args, g_initTime, pid, name.c_str());
    if (res == SSCAN_READY) {
        return true;
    }
    return false;
}

bool isWatchedPid(const DWORD pid)
{
    if (pid == 0 || pid == DWORD(-1)) return false;
    return isWatchedProcess(pid, getProcessName(pid));
}

std::wstring ansiToWstring(const std::string& str)
{
    const int size = MultiByteToWideChar(CP_ACP, 0, str.c_str(), -1, nullptr, 0);
    if (size <= 1) return L"";
    std::vector<WCHAR> buf(size, 0);
    MultiByteToWideChar(CP_ACP, 0, str.c_str(), -1, buf.data(), size);
    return buf.data();
}

// The function we want to execute on the new thread.
static void runHHinNewThread(t_hh_params args)
{
    HHScanner hhunter(args, g_initTime);
    std::unique_ptr<HHScanReport> report(hhunter.scan());
    if (report)
    {
        // in this mode only suspicious will be reported
        if (!g_hh_args.quiet || report->countReports(pesieve::SHOW_SUSPICIOUS)) {
            const std::lock_guard<std::mutex> lock(g_stdOutMutex);
            hhunter.summarizeScan(report.get(), pesieve::SHOW_SUSPICIOUS);
        }
        else {
            hhunter.writeToLog(report.get());
        }
    }
}

// Opens the process, and checks if it is the one that should be scanned. As long as the handle is open,
// the PID cannot be reused, so the selected process will not be replaced by another before the scan ends.
// Returns false if the process should not be scanned.
static bool holdWatchedProcess(DWORD pid, const ProcessEvent& event, std::shared_ptr<void>& holder)
{
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return false; // does not exist, or cannot be accessed (so it cannot be scanned either)

    holder.reset(process, CloseHandle);
    if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0) return false; // already finished

    std::wstring name = getProcessName(pid);
    // The event may be delivered with a delay, when the PID already belongs to another process.
    // Use the name from the event only if it can describe this process.
    // Do not reject processes by the time alone: the time of the event does not follow the adjustments
    // of the system clock, so after such adjustment each new process may look newer than its event.
    if (name.empty() && process_util::get_process_age(process, event.time) != process_util::PROCESS_NEWER) {
        name = event.name;
    }
    return isWatchedProcess(pid, name);
}

void ScanJobs::scan(DWORD pid, bool starting, bool allocation, const ProcessEvent& event)
{
    if (!pid || pid == DWORD(-1)) return;
    if (starting) reset(pid);
    std::lock_guard<std::mutex> lock(mutex);
    const time_t now = time(nullptr);
    sweep(now);
    Job& job = jobs[pid];
    if (starting) job.started = now;
    if (allocation) job.allocation = now;
    if (job.worker.valid() || recent(now, job.finished)) return;

    std::shared_ptr<void> holder;
    if (!holdWatchedProcess(pid, event, holder)) return;

    try {
        std::packaged_task<time_t()> task([pid, holder]() mutable {
            try {
                // the privilege is set per thread
                hhunter::util::set_debug_privilege();
                t_hh_params args = g_hh_args;
                args.pids_list.clear();
                args.names_list.clear();
                args.pids_list.insert(pid);
                runHHinNewThread(args);
            }
            catch (const std::exception& e) {
                std::cerr << "ETW scan failed for PID " << pid << ": " << e.what() << std::endl;
            }
            catch (...) {
                std::cerr << "ETW scan failed for PID " << pid << std::endl;
            }
            holder.reset();
            return time(nullptr);
        });
        std::future<time_t> result = task.get_future();
        job.thread = std::thread(std::move(task));
        job.worker = std::move(result);
    }
    catch (const std::exception& e) {
        jobs.erase(pid);
        std::cerr << "Could not start ETW scan: " << e.what() << std::endl;
    }
}

void printAllProperties(krabs::parser &parser)
{
    for (krabs::property& prop : parser.properties()) {
        std::cout << hh::util::wstring_to_utf8(prop.name()) << "\n";
    }
}

std::string ipv4FromDword(DWORD ip_dword)
{
    std::ostringstream oss;
    BYTE* ip_bytes = (BYTE*)&ip_dword;
    const size_t chunks = sizeof(DWORD);
    for (int i = 0; i < chunks; i++) {
        oss << std::dec << (unsigned int)ip_bytes[i];
        if (i < (chunks - 1))
            oss << ".";
    }
    return oss.str();
}

const wchar_t ETW_SESSION_NAME[] = L"HollowsHunter";

bool isSessionRunning(const wchar_t* name)
{
    struct {
        EVENT_TRACE_PROPERTIES properties;
        wchar_t names[2][1024];
    } info = { 0 };
    info.properties.Wnode.BufferSize = sizeof(info);
    info.properties.LoggerNameOffset = offsetof(decltype(info), names);
    info.properties.LogFileNameOffset = info.properties.LoggerNameOffset + sizeof(info.names[0]);
    return ControlTraceW(0, name, &info.properties, EVENT_TRACE_CONTROL_QUERY) == ERROR_SUCCESS;
}

void reportSessionStopped()
{
    std::cerr << "[ERROR] The ETW session was stopped from outside of this process. The system is no longer monitored!\n";
    if (isSessionRunning(ETW_SESSION_NAME)) {
        std::cerr << "The session was taken over, probably by another instance of HollowsHunter.\n";
    }
    // Windows keeps the pending events in a file on the system drive
    WCHAR sysDir[MAX_PATH] = { 0 };
    ULARGE_INTEGER available = { 0 };
    if (GetSystemDirectoryW(sysDir, MAX_PATH) && GetDiskFreeSpaceExW(sysDir, &available, nullptr, nullptr)) {
        std::cerr << "Free space on the system drive: " << std::dec << (available.QuadPart / (1024 * 1024)) << " MB\n";
    }
    std::cerr << "For the reason, check the Event Log: Microsoft-Windows-Kernel-EventTracing/Admin" << std::endl;
}

bool ETWstart(ETWProfile& settings)
{
    ScanJobs jobs;
    auto tracePtr = std::make_unique<krabs::kernel_trace>(ETW_SESSION_NAME);
    krabs::kernel_trace& trace = *tracePtr;
    g_initTime = time(NULL);

    krabs::kernel::process_provider         processProvider;
    krabs::kernel::image_load_provider      imageLoadProvider;
    krabs::kernel::virtual_alloc_provider   virtualAllocProvider;
    krabs::kernel::network_tcpip_provider   tcpIpProvider;
    krabs::kernel::object_manager_provider  objectMgrProvider;

    // Process Start Trigger
    processProvider.add_on_event_callback([&jobs](const EVENT_RECORD& record, const krabs::trace_context& trace_context)
        {
            const int OPCODE_START = 0x1;
            const int OPCODE_STOP = 0x2;
            krabs::schema schema(record, trace_context.schema_locator);
            if (schema.event_opcode() == OPCODE_STOP) {
                krabs::parser parser(schema);
                std::uint32_t pid = parser.parse<std::uint32_t>(L"ProcessId");
                jobs.reset(pid);
            }
            if (schema.event_opcode() == OPCODE_START)
            {
                krabs::parser parser(schema);
                std::uint32_t parentPid = parser.parse<std::uint32_t>(L"ParentId");

                const std::uint32_t pid = parser.parse<std::uint32_t>(L"ProcessId");
                std::wstring name = getProcessName(pid);
                if (name.empty()) {
                    // the process may have finished before the event was delivered
                    std::string imageName;
                    if (parser.try_parse<std::string>(L"ImageFileName", imageName)) {
                        name = ansiToWstring(imageName);
                    }
                }
                if (isWatchedProcess(pid, name)) {
                    if (!g_hh_args.quiet) {
                        const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
                        std::cout << std::dec << time(NULL) << " : New Process: " << hh::util::wstring_to_utf8(name) << " (" << pid << ") Parent: " << parentPid << std::endl;
                    }
                    const LARGE_INTEGER eventTime = schema.timestamp();
                    ProcessEvent event;
                    event.name = name;
                    event.time.dwLowDateTime = eventTime.LowPart;
                    event.time.dwHighDateTime = static_cast<DWORD>(eventTime.HighPart);
                    jobs.scan(pid, true, false, event);
                }

                if (isWatchedPid(parentPid)) {
                    jobs.scan(parentPid);
                }
            }
        });

    imageLoadProvider.add_on_event_callback([&jobs](const EVENT_RECORD& record, const krabs::trace_context& trace_context)
        {
            krabs::schema schema(record, trace_context.schema_locator);
            //std::wcout << schema.task_name() << " : Opcode : " << schema.opcode_name() << " : " << std::dec << schema.event_opcode() << "\n";
            if (schema.event_opcode() == 10) { // Load
                krabs::parser parser(schema);
                std::uint32_t pid = parser.parse<std::uint32_t>(L"ProcessId");
                if (!isWatchedPid(pid)) return;

                std::wstring filename = parser.parse<std::wstring>(L"FileName");
                if (!jobs.delayedLoad(pid)) {
#ifdef _DEBUG
                    const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
                    std::cout << " LOADING " <<  std::dec << pid << " : " << time(NULL) << " : IMAGE:" << hh::util::wstring_to_utf8(filename) << std::endl;
#endif
                    return;
                }
                if (!g_hh_args.quiet) {
                    const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
                    std::cout << std::dec << pid << " : " << time(NULL) << " : IMAGE:" << hh::util::wstring_to_utf8(filename) << std::endl;
                }
                jobs.scan(pid);
            }
        });

    tcpIpProvider.add_on_event_callback([&jobs](const EVENT_RECORD& record, const krabs::trace_context& trace_context)
        {
            krabs::schema schema(record, trace_context.schema_locator);
            krabs::parser parser(schema);
            std::uint32_t pid = parser.parse<std::uint32_t>(L"PID");
            if (!isWatchedPid(pid)) return;

            krabs::ip_address daddr = parser.parse<krabs::ip_address>(L"daddr");


            if (!g_hh_args.quiet) {
                const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
                std::cout << std::dec << pid << " : " << hh::util::wstring_to_utf8(schema.task_name()) << " : " << hh::util::wstring_to_utf8(schema.opcode_name());
                if (!daddr.is_ipv6) {
                    long ipv4 = daddr.v4;
                    std::cout << " -> " << ipv4FromDword(ipv4);
                }
                std::cout << "\n";
            }
            jobs.scan(pid);
        });

    objectMgrProvider.add_on_event_callback([&jobs](const EVENT_RECORD& record, const krabs::trace_context& trace_context)
        {
            krabs::schema schema(record, trace_context.schema_locator);
            if (schema.event_opcode()  == 34) // DuplicateHandle
            {
                krabs::parser parser(schema);
                std::uint32_t pid = parser.parse<std::uint32_t>(L"TargetProcessId");
                if (!isWatchedPid(pid)) return;

                if (!g_hh_args.quiet) {
                    const std::lock_guard<std::mutex> stdOutLock(g_stdOutMutex);
                    std::cout << std::dec << pid << " : " << hh::util::wstring_to_utf8(schema.task_name()) << " : " << hh::util::wstring_to_utf8(schema.opcode_name()) << "\n";
                }
                jobs.scan(pid);
            }
        });
    // Process VirtualAlloc Trigger
    virtualAllocProvider.add_on_event_callback([&jobs](const EVENT_RECORD& record, const krabs::trace_context& trace_context)
        {
            krabs::schema schema(record, trace_context.schema_locator);
            if (schema.event_opcode() == 98) // VirtualAlloc
            {
                krabs::parser parser(schema);
                std::uint32_t targetPid = parser.parse<std::uint32_t>(L"ProcessId");
                if (!isWatchedPid(targetPid)) return;

                if (!jobs.allowAllocation(targetPid)) return;

                bool doScan = false;
                LPVOID baseAddress = parser.parse<LPVOID>(L"BaseAddress");

                if (targetPid)
                {
                    doScan = isAllocationExecutable(targetPid, baseAddress);
                }

                if (doScan)
                {
                    jobs.scan(targetPid, false, true);
                }
            }
        });

    bool isOk = true;
    if (settings.tcpip) trace.enable(tcpIpProvider);
    if (settings.obj_mgr) trace.enable(objectMgrProvider);
    if (settings.process_start) trace.enable(processProvider);
    if (settings.img_load) trace.enable(imageLoadProvider);
    if (settings.allocation) trace.enable(virtualAllocProvider);
    try {
        std::cout << "Starting listener..." << std::endl;
        trace.start(); // HollowsHunter never stops the session, so it should not return
        isOk = false;
        // The session is already gone. The destructor would stop it by the name,
        // and it could be a new session, that belongs to another instance.
        tracePtr.release();
        jobs.drain(); // print the error after the last summary
        reportSessionStopped();
    }
    catch (const std::exception& err) {
        jobs.drain(); // print the error after the last summary
        std::cerr << "[ERROR] " << err.what() << std::endl;
        isOk = false;
    }
    return isOk;
}

#endif // __USE_ETW__
