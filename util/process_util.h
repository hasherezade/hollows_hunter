#pragma once

#include <windows.h>
#include <psapi.h>
#include <iostream>
#include <map>
#include <memory>
#include <vector>
#include <cwchar>
#include "suspend.h"

namespace process_util {

    inline bool is_wow_64(HANDLE process, bool* known = nullptr)
    {
        if (known) *known = false;
        HMODULE kernel32 = GetModuleHandleA("kernel32");
        if (!kernel32) return false; // should not happen

        FARPROC procPtr = GetProcAddress(kernel32, "IsWow64Process");
        if (!procPtr) {
            //this system does not have a function IsWow64Process
            return false;
        }
        BOOL(WINAPI * is_process_wow64)(IN HANDLE, OUT PBOOL)
            = (BOOL(WINAPI*)(IN HANDLE, OUT PBOOL))procPtr;

        BOOL isCurrWow64 = FALSE;
        if (!is_process_wow64(process, &isCurrWow64)) {
            return false;
        }
        if (known) *known = true;
        return isCurrWow64 ? true : false;
    }


    inline bool is_wow_64_by_pid(DWORD processID, bool& known)
    {
        known = false;
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, processID);
        if (!hProcess) {
            hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processID);
            if (!hProcess) return false;
        }
        const bool is_wow = is_wow_64(hProcess, &known);
        CloseHandle(hProcess);
        return is_wow;
    }


    inline bool get_process_path(DWORD processID, WCHAR* szProcessName, size_t processNameSize)
    {
        if (!szProcessName || !processNameSize) return false;

        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, processID);
        if (!hProcess) {
            hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processID);
            if (!hProcess) return false;
        }
        DWORD exeNameSize = static_cast<DWORD>(processNameSize);
        BOOL isOK = QueryFullProcessImageNameW(hProcess, 0, szProcessName, &exeNameSize);
        CloseHandle(hProcess);

        if (!isOK || !exeNameSize) {
            return false;
        }
        return true;
    }

    typedef std::map<DWORD, std::shared_ptr<void>> ActionTargets;

    // The process matches the entry in the snapshot if it was started before the snapshot was taken.
    inline bool is_started_before(HANDLE process, const FILETIME& snapshotTime)
    {
        FILETIME created = { 0 }, exited = { 0 }, kernel = { 0 }, user = { 0 };
        if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return false;
        return CompareFileTime(&created, &snapshotTime) <= 0;
    }

    inline std::shared_ptr<void> watch_target(DWORD pid, const WCHAR* expectedName, const FILETIME& snapshotTime)
    {
        HANDLE handle = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!handle) return {};
        std::shared_ptr<void> original(handle, CloseHandle);
        // Do not rely on the name alone: the path of a running process changes if its file was renamed,
        // and may be unavailable if the file was deleted.
        if (is_started_before(handle, snapshotTime)) return original;

        std::vector<WCHAR> path(32768);
        DWORD len = static_cast<DWORD>(path.size());
        if (!QueryFullProcessImageNameW(handle, 0, path.data(), &len)) return {};
        const WCHAR* name = wcsrchr(path.data(), L'\\');
        if (_wcsicmp(name ? name + 1 : path.data(), expectedName) != 0) return {};
        return original;
    }

    // Open first, then test the original handle. If the original is still
    // running, this handle cannot refer to a replacement with the same PID.
    inline HANDLE verified_target(DWORD pid, HANDLE original, DWORD access)
    {
        if (!original) return nullptr;
        HANDLE target = OpenProcess(access, FALSE, pid);
        if (target && WaitForSingleObject(original, 0) != WAIT_TIMEOUT) {
            CloseHandle(target);
            return nullptr;
        }
        return target;
    }

    inline size_t suspend_suspicious(const ActionTargets& targets)
    {
        size_t done = 0;
        for (const auto& entry : targets) {
            HANDLE target = verified_target(entry.first, entry.second.get(), PROCESS_ALL_ACCESS);
            if (target && suspend_process(target)) {
                ++done;
            }
            else {
                std::cerr << "Could not verify or suspend PID " << entry.first << std::endl;
            }
            if (target) CloseHandle(target);
        }
        return done;
    }

    inline size_t kill_suspicious(const ActionTargets& targets)
    {
        size_t killed = 0;
        for (const auto& entry : targets) {
            HANDLE target = verified_target(entry.first, entry.second.get(), PROCESS_TERMINATE);
            if (target && TerminateProcess(target, 0)) {
                ++killed;
            }
            else {
                std::cerr << "Could not verify or terminate PID " << entry.first << std::endl;
            }
            if (target) CloseHandle(target);
        }
        return killed;
    }

}; // namespace process_util

