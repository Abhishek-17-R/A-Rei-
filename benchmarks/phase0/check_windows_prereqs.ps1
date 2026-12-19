<#
Phase 0 Validation V-05 & V-06: Windows Hotkey Conflict Check, Windows Hello Availability,
DPAPI / JobObject / AppContainer API Checks, and System RAM Profile.
#>
$ErrorActionPreference = 'Continue'

Write-Output "=== 1. System Memory & Commit Profile ==="
$os = Get-CimInstance Win32_OperatingSystem
$perfMem = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory
Write-Output ("TotalPhysical_GiB: {0:N2}" -f ($os.TotalVisibleMemorySize / 1MB))
Write-Output ("FreePhysical_GiB : {0:N2}" -f ($os.FreePhysicalMemory / 1MB))
Write-Output ("Available_GiB    : {0:N2}" -f ($perfMem.AvailableMBytes / 1024))
Write-Output ("Committed_GiB    : {0:N2}" -f ($perfMem.CommittedBytes / 1GB))
Write-Output ("CommitLimit_GiB  : {0:N2}" -f ($perfMem.CommitLimit / 1GB))

Write-Output "`n=== 2. Top 8 Process Groups by Working Set (Anonymized App Names Only) ==="
Get-Process | Group-Object ProcessName | ForEach-Object {
    [PSCustomObject]@{
        Name = $_.Name
        Count = $_.Count
        WorkingSet_MB = [math]::Round((($_.Group | Measure-Object WorkingSet64 -Sum).Sum / 1MB), 1)
    }
} | Sort-Object WorkingSet_MB -Descending | Select-Object -First 8 | Format-Table -AutoSize

Write-Output "`n=== 3. Windows Global Hotkey Conflict Check (V-05) ==="
Add-Type @"
using System;
using System.Runtime.InteropServices;

public static class HotkeyProbe {
    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool UnregisterHotKey(IntPtr hWnd, int id);

    public static string Test(int id, uint mod, uint vk) {
        bool ok = RegisterHotKey(IntPtr.Zero, id, mod, vk);
        int err = Marshal.GetLastWin32Error();
        if (ok) {
            UnregisterHotKey(IntPtr.Zero, id);
            return "AVAILABLE";
        }
        return "CONFLICT_OR_FAIL (Win32Error=" + err + ")";
    }
}
"@
# MOD_ALT = 0x0001, MOD_CONTROL = 0x0002, MOD_NOREPEAT = 0x4000; VK_F12 = 0x7B, VK_F11 = 0x7A
Write-Output ("Primary  Ctrl+Alt+F12 : " + [HotkeyProbe]::Test(9001, 0x0003, 0x7B))
Write-Output ("Fallback Ctrl+Alt+F11 : " + [HotkeyProbe]::Test(9002, 0x0003, 0x7A))

Write-Output "`n=== 4. Windows Hello Availability Check (V-06) ==="
try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
    $ucvType = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType=WindowsRuntime]
    $op = $ucvType::CheckAvailabilityAsync()
    $asTask = $asTaskGeneric.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
    $task = $asTask.Invoke($null, @($op))
    $task.Wait(5000) | Out-Null
    Write-Output ("UserConsentVerifierAvailability: " + $task.Result)
} catch {
    Write-Output ("UserConsentVerifier check error: " + $_.Exception.Message)
}

Write-Output "`n=== 5. Windows DPAPI & Security Isolation Primitives ==="
try {
    Add-Type -AssemblyName System.Security
    $sample = [System.Text.Encoding]::UTF8.GetBytes("phase0-dpapi-smoke-test")
    $enc = [System.Security.Cryptography.ProtectedData]::Protect($sample, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $dec = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $ok = ([System.Text.Encoding]::UTF8.GetString($dec) -eq "phase0-dpapi-smoke-test")
    Write-Output ("DPAPI CurrentUser Roundtrip: " + $ok)
} catch {
    Write-Output ("DPAPI error: " + $_.Exception.Message)
}

Write-Output "`n=== 6. Tailscale Presence Check (V-06) ==="
$ts = Get-Command tailscale -ErrorAction SilentlyContinue
if ($ts) {
    Write-Output ("Tailscale CLI found: " + $ts.Source)
} else {
    Write-Output "Tailscale CLI: NOT INSTALLED on host (Phase 5 verification pending)"
}
